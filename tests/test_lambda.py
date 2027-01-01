import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from urllib.error import HTTPError

import boto3
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from moto import mock_aws

import lambda_function
from conftest import AMI, AVAILABILITY_ZONE, REGION


def make_finding(resource_id, age_days=60, tags=None, resource_type="ebs_volume"):
    if tags is None:
        tags = {}
    return lambda_function.make_finding(resource_type, resource_id, REGION, "test", age_days, tags)


def make_load_balancer_client(balancer_type, default_actions, rule_actions):
    # Pretend to be AWS with one old load balancer that has no target groups.
    load_balancer = {
        "LoadBalancerArn": "lb",
        "LoadBalancerName": "lb",
        "CreatedTime": datetime.now(UTC) - timedelta(days=60),
        "Type": balancer_type,
    }
    listener = {"ListenerArn": "listener", "DefaultActions": default_actions}
    rule = {"Actions": rule_actions}

    # Each list item is one page. Empty first pages check that later pages are read.
    pages = {
        "describe_load_balancers": [{"LoadBalancers": [load_balancer]}],
        "describe_target_groups": [{"TargetGroups": []}],
        "describe_listeners": [{"Listeners": []}, {"Listeners": [listener]}],
        "describe_rules": [{"Rules": []}, {"Rules": [rule]}],
    }
    paginators = {}
    for operation, operation_pages in pages.items():
        paginator = MagicMock()
        paginator.paginate.return_value = operation_pages
        paginators[operation] = paginator

    def get_paginator(operation):
        return paginators[operation]

    client = MagicMock()
    client.get_paginator.side_effect = get_paginator
    client.describe_tags.return_value = {"TagDescriptions": [{"Tags": []}]}
    return client, paginators


def test_get_pages_passes_parameters_and_returns_all_pages():
    client = MagicMock()
    pages = [{"Items": ["first"]}, {"Items": ["second"]}]
    client.get_paginator.return_value.paginate.return_value = pages
    filters = [{"Name": "status", "Values": ["available"]}]

    result = lambda_function.get_pages(client, "describe_volumes", Filters=filters)

    assert list(result) == pages
    client.get_paginator.assert_called_once_with("describe_volumes")
    client.get_paginator.return_value.paginate.assert_called_once_with(Filters=filters)


def test_keep_tag_protects():
    findings = [make_finding("a", tags={"janitor:keep": "true"})]
    lambda_function.decide(findings)
    assert findings[0]["verdict"] == "protected"


def test_dry_run_keeps_findings(monkeypatch):
    monkeypatch.setattr(lambda_function, "DRY_RUN", True)
    findings = [make_finding("a")]
    lambda_function.decide(findings)

    deleted, errors = lambda_function.delete_eligible(findings)

    assert deleted == 0
    assert errors == 0
    assert findings[0]["verdict"] == "report"


def test_invalid_dry_run_value_stays_enabled():
    assert lambda_function.dry_run_enabled("false") is False
    assert lambda_function.dry_run_enabled(" FALSE ") is False
    assert lambda_function.dry_run_enabled("fasle") is True
    assert lambda_function.dry_run_enabled("") is True


@mock_aws
def test_delete_limit_is_applied(monkeypatch):
    monkeypatch.setattr(lambda_function, "DRY_RUN", False)
    monkeypatch.setattr(lambda_function, "MAX_DELETIONS", 1)
    ec2 = boto3.client("ec2")
    first = ec2.allocate_address(Domain="vpc")["AllocationId"]
    second = ec2.allocate_address(Domain="vpc")["AllocationId"]
    findings = [
        make_finding(first, age_days=60, resource_type="elastic_ip"),
        make_finding(second, age_days=50, resource_type="elastic_ip"),
    ]

    deleted, errors = lambda_function.delete_eligible(findings)

    assert deleted == 1
    assert errors == 0
    remaining = {address["AllocationId"] for address in ec2.describe_addresses()["Addresses"]}
    assert len(remaining) == 1


@pytest.mark.parametrize(
    "error",
    [
        ClientError({"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "ReleaseAddress"),
        EndpointConnectionError(endpoint_url="https://ec2.example.invalid"),
    ],
)
def test_delete_failure_is_reported_and_other_findings_continue(monkeypatch, error):
    monkeypatch.setattr(lambda_function, "DRY_RUN", False)
    monkeypatch.setattr(lambda_function, "MAX_DELETIONS", 10)
    findings = [
        make_finding("first", resource_type="elastic_ip"),
        make_finding("second", resource_type="elastic_ip"),
    ]

    def delete(finding, region):
        if finding["id"] == "first":
            raise error

    monkeypatch.setattr(lambda_function, "delete_finding", delete)

    assert lambda_function.delete_eligible(findings) == (1, 1)
    assert findings[0]["verdict"] == "error"
    assert findings[0]["reason"] == str(error)
    assert findings[1]["verdict"] == "deleted"


def test_unexpected_delete_error_is_not_hidden(monkeypatch):
    monkeypatch.setattr(lambda_function, "DRY_RUN", False)
    monkeypatch.setattr(lambda_function, "MAX_DELETIONS", 10)

    def delete(finding, region):
        raise ValueError("unexpected failure")

    monkeypatch.setattr(lambda_function, "delete_finding", delete)

    with pytest.raises(ValueError, match="unexpected failure"):
        lambda_function.delete_eligible([make_finding("first", resource_type="elastic_ip")])


@mock_aws
def test_protected_volume_is_not_deleted(monkeypatch):
    monkeypatch.setattr(lambda_function, "DRY_RUN", False)
    ec2 = boto3.client("ec2")
    volume = ec2.create_volume(
        AvailabilityZone=AVAILABILITY_ZONE,
        Size=10,
        TagSpecifications=[
            {"ResourceType": "volume", "Tags": [{"Key": "janitor:keep", "Value": "true"}]}
        ],
    )
    finding = make_finding(volume["VolumeId"], age_days=60, tags={"janitor:keep": "true"})
    lambda_function.decide([finding])

    deleted, errors = lambda_function.delete_eligible([finding])

    assert deleted == 0
    assert errors == 0
    assert finding["verdict"] == "protected"


def test_allowlist_exact_id(monkeypatch):
    monkeypatch.setattr(lambda_function, "ALLOWLIST_IDS", ["vol-exact"])
    findings = [make_finding("vol-exact"), make_finding("vol-other")]
    lambda_function.decide(findings)
    verdicts = {}
    for finding in findings:
        verdicts[finding["id"]] = finding["verdict"]
    assert verdicts == {"vol-exact": "protected", "vol-other": "report"}


def test_allowlist_trailing_star(monkeypatch):
    monkeypatch.setattr(lambda_function, "ALLOWLIST_IDS", ["vol-keep-*"])
    findings = [make_finding("vol-keep-1")]
    lambda_function.decide(findings)
    assert findings[0]["verdict"] == "protected"


def test_new_resource_is_too_new(monkeypatch):
    monkeypatch.setattr(lambda_function, "MIN_AGE_DAYS", 14)
    findings = [make_finding("new", age_days=3)]
    lambda_function.decide(findings)
    assert findings[0]["verdict"] == "too_new"


def test_unknown_age_is_reported():
    findings = [make_finding("ip", age_days=None)]
    lambda_function.decide(findings)
    assert findings[0]["verdict"] == "report"


def test_oldest_comes_first():
    findings = [make_finding("a", age_days=20), make_finding("b", age_days=500)]
    lambda_function.decide(findings)
    assert findings[0]["id"] == "b"


@mock_aws
def test_unattached_volume_is_found():
    ec2 = boto3.client("ec2")
    volume = ec2.create_volume(AvailabilityZone=AVAILABILITY_ZONE, Size=10)

    found = lambda_function.find_volumes(REGION)

    assert len(found) == 1
    assert found[0]["id"] == volume["VolumeId"]
    assert found[0]["age_days"] is None
    assert "time since detachment unknown" in found[0]["reason"]


@mock_aws
@pytest.mark.parametrize("dry_run", [True, False])
def test_unattached_volume_is_reported_but_not_deleted(monkeypatch, dry_run):
    monkeypatch.setattr(lambda_function, "SCANNERS", ["ebs_volumes"])
    monkeypatch.setattr(lambda_function, "REGIONS", [REGION])
    monkeypatch.setattr(lambda_function, "DRY_RUN", dry_run)
    monkeypatch.setattr(lambda_function, "MIN_AGE_DAYS", 14)
    ec2 = boto3.client("ec2")
    volume = ec2.create_volume(AvailabilityZone=AVAILABILITY_ZONE, Size=10)

    summary = lambda_function.lambda_handler({}, None)

    assert summary == {"findings": 1, "to_review": 1, "deleted": 0, "errors": 0}
    assert ec2.describe_volumes(VolumeIds=[volume["VolumeId"]])["Volumes"]


def test_volume_cannot_be_deleted_directly():
    with pytest.raises(ValueError, match="not deletable: ebs_volume"):
        lambda_function.delete_finding(make_finding("vol-123"), REGION)


@mock_aws
def test_attached_volume_is_not_found():
    ec2 = boto3.client("ec2")
    volume = ec2.create_volume(AvailabilityZone=AVAILABILITY_ZONE, Size=10)
    instance = ec2.run_instances(ImageId=AMI, MinCount=1, MaxCount=1)["Instances"][0]
    ec2.attach_volume(
        VolumeId=volume["VolumeId"], InstanceId=instance["InstanceId"], Device="/dev/sdf"
    )

    assert lambda_function.find_volumes(REGION) == []


@mock_aws
def test_snapshot_of_deleted_volume_is_found(monkeypatch):
    monkeypatch.setattr(lambda_function, "SNAPSHOT_MAX_AGE_DAYS", 0)
    ec2 = boto3.client("ec2")
    volume = ec2.create_volume(AvailabilityZone=AVAILABILITY_ZONE, Size=5)
    snapshot = ec2.create_snapshot(VolumeId=volume["VolumeId"])
    ec2.delete_volume(VolumeId=volume["VolumeId"])

    found_ids = []
    for finding in lambda_function.find_snapshots(REGION):
        found_ids.append(finding["id"])

    assert snapshot["SnapshotId"] in found_ids


@mock_aws
def test_snapshot_of_existing_volume_is_not_found(monkeypatch):
    monkeypatch.setattr(lambda_function, "SNAPSHOT_MAX_AGE_DAYS", 0)
    ec2 = boto3.client("ec2")
    volume = ec2.create_volume(AvailabilityZone=AVAILABILITY_ZONE, Size=5)
    snapshot = ec2.create_snapshot(VolumeId=volume["VolumeId"])

    found_ids = []
    for finding in lambda_function.find_snapshots(REGION):
        found_ids.append(finding["id"])

    assert snapshot["SnapshotId"] not in found_ids


def test_snapshot_scanner_checks_every_ami_page(monkeypatch):
    monkeypatch.setattr(lambda_function, "SNAPSHOT_MAX_AGE_DAYS", 0)
    snapshot_id = "snap-used-by-later-page-ami"

    class Paginator:
        def __init__(self, pages):
            self.pages = pages

        def paginate(self, **kwargs):
            return self.pages

    class Ec2Client:
        def get_paginator(self, operation):
            pages = {
                "describe_volumes": [{"Volumes": []}],
                # The snapshot is used on the second page and must be kept.
                "describe_images": [
                    {"Images": []},
                    {"Images": [{"BlockDeviceMappings": [{"Ebs": {"SnapshotId": snapshot_id}}]}]},
                ],
                "describe_snapshots": [
                    {
                        "Snapshots": [
                            {
                                "SnapshotId": snapshot_id,
                                "VolumeId": "vol-deleted",
                                "StartTime": datetime.now(UTC),
                                "VolumeSize": 5,
                            }
                        ]
                    }
                ],
            }
            return Paginator(pages[operation])

    monkeypatch.setattr(lambda_function.boto3, "client", lambda *args, **kwargs: Ec2Client())

    assert lambda_function.find_snapshots(REGION) == []


def test_ami_scanner_checks_all_pages_and_applies_protection(monkeypatch):
    client = MagicMock()
    old_date = (datetime.now(UTC) - timedelta(days=60)).isoformat()
    new_date = datetime.now(UTC).isoformat()
    instance_pages = [
        {"Reservations": []},
        {"Reservations": [{"Instances": [{"ImageId": "ami-used"}, {}]}]},
    ]
    image_pages = [
        {
            "Images": [
                {"ImageId": "ami-used", "CreationDate": old_date},
                {
                    "ImageId": "ami-keep",
                    "CreationDate": old_date,
                    "Tags": [{"Key": "janitor:keep", "Value": "true"}],
                },
            ]
        },
        {
            "Images": [
                {"ImageId": "ami-new", "CreationDate": new_date},
                {"ImageId": "ami-old", "CreationDate": old_date},
            ]
        },
    ]
    paginators = {
        "describe_instances": MagicMock(paginate=MagicMock(return_value=instance_pages)),
        "describe_images": MagicMock(paginate=MagicMock(return_value=image_pages)),
    }
    client.get_paginator.side_effect = lambda operation: paginators[operation]
    monkeypatch.setattr(lambda_function.boto3, "client", lambda *args, **kwargs: client)
    monkeypatch.setattr(lambda_function, "MIN_AGE_DAYS", 14)
    monkeypatch.setattr(lambda_function, "ALLOWLIST_IDS", [])

    findings = lambda_function.run_scanner("amis", REGION)
    lambda_function.decide(findings)
    by_id = {finding["id"]: finding for finding in findings}

    assert set(by_id) == {"ami-keep", "ami-new", "ami-old"}
    assert by_id["ami-keep"]["verdict"] == "protected"
    assert by_id["ami-new"]["verdict"] == "too_new"
    assert by_id["ami-old"]["verdict"] == "report"
    assert by_id["ami-old"]["age_days"] == 60
    assert by_id["ami-old"]["type"] == "ami"
    assert by_id["ami-old"]["region"] == REGION
    paginators["describe_instances"].paginate.assert_called_once_with()
    paginators["describe_images"].paginate.assert_called_once_with(
        Owners=["self"], Filters=[{"Name": "state", "Values": ["available"]}]
    )


@mock_aws
def test_ami_handler_reports_but_never_deregisters(monkeypatch):
    monkeypatch.setattr(lambda_function, "SCANNERS", ["amis"])
    monkeypatch.setattr(lambda_function, "REGIONS", [REGION])
    monkeypatch.setattr(lambda_function, "MIN_AGE_DAYS", 0)
    monkeypatch.setattr(lambda_function, "DRY_RUN", False)
    ec2 = boto3.client("ec2")
    image_id = ec2.register_image(Name="unused-image", Architecture="x86_64")["ImageId"]

    summary = lambda_function.lambda_handler({}, None)

    assert summary == {"findings": 1, "to_review": 1, "deleted": 0, "errors": 0}
    assert ec2.describe_images(ImageIds=[image_id])["Images"]


def test_ami_scanner_propagates_instance_lookup_error(monkeypatch):
    client = MagicMock()
    client.get_paginator.return_value.paginate.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "DescribeInstances"
    )
    monkeypatch.setattr(lambda_function.boto3, "client", lambda *args, **kwargs: client)

    with pytest.raises(ClientError):
        lambda_function.find_amis(REGION)


def test_rds_snapshot_scanner_only_finds_old_orphaned_manual_snapshots(monkeypatch):
    now = datetime.now(UTC)
    monkeypatch.setattr(lambda_function, "SNAPSHOT_MAX_AGE_DAYS", 30)
    client = MagicMock()
    database_pages = [{"DBInstances": []}, {"DBInstances": [{"DBInstanceIdentifier": "active"}]}]
    snapshot_pages = [
        {
            "DBSnapshots": [
                {
                    "DBSnapshotIdentifier": "old-orphan",
                    "DBInstanceIdentifier": "deleted",
                    "SnapshotCreateTime": now - timedelta(days=60),
                    "AllocatedStorage": 20,
                    "TagList": [{"Key": "janitor:keep", "Value": "true"}],
                },
                {
                    "DBSnapshotIdentifier": "recent-orphan",
                    "DBInstanceIdentifier": "deleted",
                    "SnapshotCreateTime": now - timedelta(days=5),
                },
            ]
        },
        {
            "DBSnapshots": [
                {
                    "DBSnapshotIdentifier": "active-database",
                    "DBInstanceIdentifier": "active",
                    "SnapshotCreateTime": now - timedelta(days=60),
                },
                {"DBSnapshotIdentifier": "creating"},
            ]
        },
    ]
    paginators = {
        "describe_db_instances": MagicMock(paginate=MagicMock(return_value=database_pages)),
        "describe_db_snapshots": MagicMock(paginate=MagicMock(return_value=snapshot_pages)),
    }
    client.get_paginator.side_effect = lambda operation: paginators[operation]
    monkeypatch.setattr(lambda_function.boto3, "client", lambda *args, **kwargs: client)

    findings = lambda_function.find_rds_snapshots(REGION)

    assert [finding["id"] for finding in findings] == ["old-orphan"]
    assert findings[0]["type"] == "rds_snapshot"
    assert findings[0]["region"] == REGION
    assert findings[0]["tags"] == {"janitor:keep": "true"}
    paginators["describe_db_snapshots"].paginate.assert_called_once_with(SnapshotType="manual")


@pytest.mark.parametrize(
    ("setting", "dry_run", "expected_deleted"),
    [
        (None, False, 0),
        ("false", False, 0),
        ("yes", False, 0),
        ("true", True, 0),
        (" TRUE ", False, 1),
    ],
)
def test_rds_snapshot_deletion_requires_explicit_opt_in(
    monkeypatch, setting, dry_run, expected_deleted
):
    if setting is None:
        monkeypatch.delenv("JANITOR_DELETE_RDS_SNAPSHOTS", raising=False)
    else:
        monkeypatch.setenv("JANITOR_DELETE_RDS_SNAPSHOTS", setting)
    monkeypatch.setattr(lambda_function, "DRY_RUN", dry_run)
    monkeypatch.setattr(lambda_function, "MAX_DELETIONS", 10)
    monkeypatch.setattr(lambda_function, "MIN_AGE_DAYS", 14)
    monkeypatch.setattr(lambda_function, "ALLOWLIST_IDS", [])
    client = MagicMock()
    monkeypatch.setattr(lambda_function.boto3, "client", lambda *args, **kwargs: client)
    findings = [
        make_finding("old", age_days=100, resource_type="rds_snapshot"),
        make_finding(
            "protected", age_days=100, tags={"janitor:keep": "true"}, resource_type="rds_snapshot"
        ),
        make_finding("recent", age_days=1, resource_type="rds_snapshot"),
    ]
    lambda_function.decide(findings)

    deleted, errors = lambda_function.delete_eligible(findings)

    assert (deleted, errors) == (expected_deleted, 0)
    if expected_deleted:
        client.delete_db_snapshot.assert_called_once_with(DBSnapshotIdentifier="old")
    else:
        client.delete_db_snapshot.assert_not_called()
        assert findings[0]["verdict"] == "report"
    assert findings[1]["verdict"] == "protected"
    assert findings[2]["verdict"] == "too_new"


def test_rds_snapshot_cannot_be_deleted_directly_without_opt_in(monkeypatch):
    monkeypatch.delenv("JANITOR_DELETE_RDS_SNAPSHOTS", raising=False)

    with pytest.raises(ValueError, match="RDS snapshot deletion is not enabled"):
        lambda_function.delete_finding(make_finding("backup", resource_type="rds_snapshot"), REGION)


@pytest.mark.parametrize("balancer_type", ["application", "network"])
def test_load_balancer_scanner_skips_registered_targets(monkeypatch, balancer_type):
    created = datetime.now(UTC) - timedelta(days=40)
    client = MagicMock()
    load_balancer_pages = [
        {
            "LoadBalancers": [
                {
                    "LoadBalancerArn": arn,
                    "LoadBalancerName": arn,
                    "CreatedTime": created,
                    "Type": balancer_type,
                }
                for arn in ["no-groups", "empty-group", "registered"]
            ]
        }
    ]
    group_pages_by_balancer = {
        "no-groups": [{"TargetGroups": []}],
        "empty-group": [{"TargetGroups": [{"TargetGroupArn": "empty"}]}],
        "registered": [
            {"TargetGroups": [{"TargetGroupArn": "empty"}]},
            {"TargetGroups": [{"TargetGroupArn": "active"}]},
        ],
    }

    def get_target_groups(LoadBalancerArn):
        return group_pages_by_balancer[LoadBalancerArn]

    load_balancer_paginator = MagicMock()
    load_balancer_paginator.paginate.return_value = load_balancer_pages
    target_group_paginator = MagicMock()
    target_group_paginator.paginate.side_effect = get_target_groups
    paginators = {
        "describe_load_balancers": load_balancer_paginator,
        "describe_target_groups": target_group_paginator,
        "describe_listeners": MagicMock(paginate=MagicMock(return_value=[{"Listeners": []}])),
    }

    def get_paginator(operation):
        return paginators[operation]

    client.get_paginator.side_effect = get_paginator

    def get_target_health(TargetGroupArn):
        if TargetGroupArn == "empty":
            return {"TargetHealthDescriptions": []}
        assert TargetGroupArn == "active"
        return {"TargetHealthDescriptions": [{"Target": {"Id": "i-1"}}]}

    client.describe_target_health.side_effect = get_target_health
    client.describe_tags.return_value = {
        "TagDescriptions": [{"Tags": [{"Key": "owner", "Value": "team"}]}]
    }
    monkeypatch.setattr(lambda_function.boto3, "client", lambda *args, **kwargs: client)

    findings = lambda_function.find_load_balancers(REGION)

    # A target in any group means the load balancer is in use.
    assert [finding["id"] for finding in findings] == ["no-groups", "empty-group"]
    assert all(finding["type"] == "load_balancer" for finding in findings)
    assert all(finding["tags"] == {"owner": "team"} for finding in findings)
    assert all(balancer_type in finding["reason"] for finding in findings)
    assert client.describe_tags.call_count == 2


@pytest.mark.parametrize(
    ("default_actions", "rule_actions"),
    [
        ([{"Type": "redirect"}], []),
        ([{"Type": "fixed-response"}], []),
        ([{"Type": "forward"}], [{"Type": "redirect"}]),
        ([{"Type": "forward"}], [{"Type": "fixed-response"}]),
        ([{"Type": "authenticate-oidc"}, {"Type": "forward"}], []),
        ([{"Type": "forward"}], [{}]),
    ],
)
def test_load_balancer_with_targetless_actions_is_not_deleted(
    monkeypatch, default_actions, rule_actions
):
    client, paginators = make_load_balancer_client("application", default_actions, rule_actions)
    monkeypatch.setattr(lambda_function.boto3, "client", lambda *args, **kwargs: client)
    monkeypatch.setattr(lambda_function, "SCANNERS", ["load_balancers"])
    monkeypatch.setattr(lambda_function, "REGIONS", [REGION])
    monkeypatch.setattr(lambda_function, "DRY_RUN", False)

    summary = lambda_function.lambda_handler({}, None)

    assert summary["findings"] == 0
    assert summary["deleted"] == 0
    client.delete_load_balancer.assert_not_called()
    paginators["describe_listeners"].paginate.assert_called_once_with(LoadBalancerArn="lb")


@pytest.mark.parametrize("balancer_type", ["application", "network"])
def test_load_balancer_with_only_forwarding_and_no_targets_is_found(monkeypatch, balancer_type):
    forward = [{"Type": "forward"}]
    client, paginators = make_load_balancer_client(balancer_type, forward, forward)
    monkeypatch.setattr(lambda_function.boto3, "client", lambda *args, **kwargs: client)

    findings = lambda_function.find_load_balancers(REGION)

    assert [finding["id"] for finding in findings] == ["lb"]
    if balancer_type == "network":
        paginators["describe_rules"].paginate.assert_not_called()


@pytest.mark.parametrize("operation", ["describe_listeners", "describe_rules"])
def test_load_balancer_listener_lookup_failure_stops_scan(monkeypatch, operation):
    forward = [{"Type": "forward"}]
    client, paginators = make_load_balancer_client("application", forward, forward)
    paginators[operation].paginate.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Denied"}}, operation
    )
    monkeypatch.setattr(lambda_function.boto3, "client", lambda *args, **kwargs: client)

    with pytest.raises(ClientError):
        lambda_function.find_load_balancers(REGION)


def test_classic_load_balancer_scanner_skips_registered_instances(monkeypatch):
    created = datetime.now(UTC) - timedelta(days=40)
    client = MagicMock()
    client.get_paginator.return_value.paginate.return_value = [
        {
            "LoadBalancerDescriptions": [
                {"LoadBalancerName": "empty", "CreatedTime": created, "Instances": []},
                {
                    "LoadBalancerName": "in-use",
                    "CreatedTime": created,
                    "Instances": [{"InstanceId": "i-1"}],
                },
            ]
        }
    ]
    client.describe_tags.return_value = {
        "TagDescriptions": [{"Tags": [{"Key": "janitor:keep", "Value": "true"}]}]
    }
    monkeypatch.setattr(lambda_function.boto3, "client", lambda *args, **kwargs: client)

    findings = lambda_function.find_classic_load_balancers(REGION)

    assert len(findings) == 1
    assert findings[0]["id"] == "empty"
    assert findings[0]["type"] == "classic_lb"
    assert findings[0]["tags"] == {"janitor:keep": "true"}
    client.describe_tags.assert_called_once_with(LoadBalancerNames=["empty"])


@mock_aws
def test_free_elastic_ip_is_found():
    ec2 = boto3.client("ec2")
    address = ec2.allocate_address(Domain="vpc")

    found = lambda_function.find_elastic_ips(REGION)

    assert len(found) == 1
    assert found[0]["id"] == address["AllocationId"]
    assert found[0]["age_days"] is None


def test_security_group_scanner_checks_all_pages_and_references(monkeypatch):
    client = MagicMock()
    group_pages = [
        {
            "SecurityGroups": [
                {
                    "GroupId": "sg-unused",
                    "GroupName": "unused",
                    "Tags": [{"Key": "janitor:keep", "Value": "true"}],
                },
                {"GroupId": "sg-default", "GroupName": "default"},
                {"GroupId": "sg-attached", "GroupName": "attached"},
                {"GroupId": "sg-ingress", "GroupName": "ingress"},
                {"GroupId": "sg-egress", "GroupName": "egress"},
            ]
        },
        {
            "SecurityGroups": [
                {
                    "GroupId": "sg-source",
                    "GroupName": "source",
                    "IpPermissions": [{"UserIdGroupPairs": [{"GroupId": "sg-ingress"}, {}]}],
                    "IpPermissionsEgress": [{"UserIdGroupPairs": [{"GroupId": "sg-egress"}]}],
                }
            ]
        },
    ]
    interface_pages = [
        {"NetworkInterfaces": []},
        {"NetworkInterfaces": [{"Groups": [{"GroupId": "sg-attached"}, {"GroupId": "sg-source"}]}]},
    ]
    paginators = {
        "describe_security_groups": MagicMock(paginate=MagicMock(return_value=group_pages)),
        "describe_network_interfaces": MagicMock(paginate=MagicMock(return_value=interface_pages)),
    }

    def get_paginator(operation):
        return paginators[operation]

    client.get_paginator.side_effect = get_paginator
    monkeypatch.setattr(lambda_function.boto3, "client", lambda *args, **kwargs: client)

    findings = lambda_function.run_scanner("security_groups", REGION)

    assert len(findings) == 1
    assert findings[0]["id"] == "sg-unused"
    assert findings[0]["type"] == "security_group"
    assert findings[0]["region"] == REGION
    assert findings[0]["age_days"] is None
    assert findings[0]["tags"] == {"janitor:keep": "true"}
    lambda_function.decide(findings)
    assert findings[0]["verdict"] == "protected"
    for paginator in paginators.values():
        paginator.paginate.assert_called_once_with()


@mock_aws
def test_security_group_handler_reports_but_never_deletes(monkeypatch):
    monkeypatch.setattr(lambda_function, "SCANNERS", ["security_groups"])
    monkeypatch.setattr(lambda_function, "REGIONS", [REGION])
    monkeypatch.setattr(lambda_function, "DRY_RUN", False)
    ec2 = boto3.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    group = ec2.create_security_group(GroupName="unused", Description="test", VpcId=vpc_id)
    group_id = group["GroupId"]

    summary = lambda_function.lambda_handler({}, None)

    assert summary == {"findings": 1, "to_review": 1, "deleted": 0, "errors": 0}
    assert ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]


def test_security_group_scanner_propagates_network_interface_errors(monkeypatch):
    client = MagicMock()
    client.get_paginator.return_value.paginate.side_effect = [
        [{"SecurityGroups": [{"GroupId": "sg-1", "GroupName": "candidate"}]}],
        ClientError({"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "Describe"),
    ]
    monkeypatch.setattr(lambda_function.boto3, "client", lambda *args, **kwargs: client)

    with pytest.raises(ClientError):
        lambda_function.find_security_groups(REGION)


@mock_aws
def test_instance_without_owner_tag_is_found(monkeypatch):
    monkeypatch.setattr(lambda_function, "REQUIRED_TAGS", ["owner"])
    ec2 = boto3.client("ec2")
    ec2.run_instances(ImageId=AMI, MinCount=1, MaxCount=1)

    found = lambda_function.find_untagged(REGION)

    assert len(found) == 1


@mock_aws
def test_instance_with_owner_tag_is_not_found(monkeypatch):
    monkeypatch.setattr(lambda_function, "REQUIRED_TAGS", ["owner"])
    ec2 = boto3.client("ec2")
    ec2.run_instances(
        ImageId=AMI,
        MinCount=1,
        MaxCount=1,
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "owner", "Value": "me"}]}],
    )

    assert lambda_function.find_untagged(REGION) == []


@mock_aws
def test_lambda_reports_and_deletes_nothing(monkeypatch):
    monkeypatch.setattr(lambda_function, "MIN_AGE_DAYS", 0)
    monkeypatch.setattr(lambda_function, "SCANNERS", ["ebs_volumes"])
    monkeypatch.setattr(lambda_function, "REGIONS", [REGION])
    ec2 = boto3.client("ec2")
    ec2.create_volume(AvailabilityZone=AVAILABILITY_ZONE, Size=10)

    summary = lambda_function.lambda_handler({}, None)

    assert summary["findings"] == 1
    assert summary["to_review"] == 1
    assert len(ec2.describe_volumes()["Volumes"]) == 1  # still there


@pytest.mark.parametrize("setting", [None, "false", "invalid"])
def test_lambda_skips_empty_report_by_default(monkeypatch, setting, capsys):
    monkeypatch.setattr(lambda_function, "REGIONS", [])
    monkeypatch.setattr(lambda_function, "SCANNERS", [])
    monkeypatch.setenv("SNS_TOPIC_ARN", f"arn:aws:sns:{REGION}:123456789012:reports")
    monkeypatch.setenv("JANITOR_SLACK_URL", "https://hooks.slack.invalid/example")
    if setting is None:
        monkeypatch.delenv("JANITOR_SEND_EMPTY_REPORT", raising=False)
    else:
        monkeypatch.setenv("JANITOR_SEND_EMPTY_REPORT", setting)

    def unexpected_delivery(*args, **kwargs):
        pytest.fail("No report should be sent")

    monkeypatch.setattr(lambda_function.boto3, "client", unexpected_delivery)
    monkeypatch.setattr(lambda_function, "send_slack_report", unexpected_delivery)

    summary = lambda_function.lambda_handler({}, None)

    assert summary == {"findings": 0, "to_review": 0, "deleted": 0, "errors": 0}
    assert "summary:" in capsys.readouterr().out


def test_lambda_sends_heartbeat_when_enabled(monkeypatch):
    published = []
    slack_reports = []
    webhook_url = "https://hooks.slack.invalid/example"

    class FakeSnsClient:
        def publish(self, **kwargs):
            published.append(kwargs)

    monkeypatch.setattr(lambda_function, "REGIONS", [])
    monkeypatch.setattr(lambda_function, "SCANNERS", [])
    monkeypatch.setenv("SNS_TOPIC_ARN", f"arn:aws:sns:{REGION}:123456789012:reports")
    monkeypatch.setenv("JANITOR_SLACK_URL", webhook_url)
    monkeypatch.setenv("JANITOR_SEND_EMPTY_REPORT", " TRUE ")
    monkeypatch.setattr(
        lambda_function.boto3,
        "client",
        lambda service, **kwargs: FakeSnsClient(),
    )
    monkeypatch.setattr(
        lambda_function,
        "send_slack_report",
        lambda url, findings, summary: slack_reports.append(url),
    )

    summary = lambda_function.lambda_handler({}, None)

    assert summary["findings"] == 0
    assert len(published) == 1
    assert "0 findings" in published[0]["Message"]
    assert slack_reports == [webhook_url]


def test_lambda_sends_report_with_protected_finding(monkeypatch):
    published = []
    slack_reports = []

    class FakeSnsClient:
        def publish(self, **kwargs):
            published.append(kwargs)

    monkeypatch.setattr(lambda_function, "REGIONS", [REGION])
    monkeypatch.setattr(lambda_function, "SCANNERS", ["ebs_volumes"])
    finding = make_finding("a", tags={"janitor:keep": "true"})
    monkeypatch.setattr(lambda_function, "run_scanner", lambda *args: [finding])
    monkeypatch.delenv("JANITOR_SEND_EMPTY_REPORT", raising=False)
    monkeypatch.setenv("SNS_TOPIC_ARN", f"arn:aws:sns:{REGION}:123456789012:reports")
    monkeypatch.setenv("JANITOR_SLACK_URL", "https://hooks.slack.invalid/example")
    monkeypatch.setattr(lambda_function.boto3, "client", lambda *args, **kwargs: FakeSnsClient())
    monkeypatch.setattr(
        lambda_function, "send_slack_report", lambda *args: slack_reports.append(args)
    )

    summary = lambda_function.lambda_handler({}, None)

    assert summary["findings"] == 1
    assert summary["to_review"] == 0
    assert len(published) == 1
    assert len(slack_reports) == 1


def test_slack_report_posts_to_webhook_url(monkeypatch):
    webhook_url = "https://hooks.slack.invalid/example"
    findings = []
    summary = {"findings": 0, "to_review": 0, "deleted": 0, "errors": 0}
    requests = []

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(request, timeout):
        requests.append((request, timeout))
        return FakeResponse()

    monkeypatch.setattr(lambda_function, "urlopen", fake_urlopen)

    lambda_function.send_slack_report(webhook_url, findings, summary)

    request, timeout = requests[0]
    assert request.full_url == webhook_url
    assert request.method == "POST"
    assert request.headers["Content-type"] == "application/json"
    assert json.loads(request.data)["text"] == lambda_function.make_text(findings, summary)
    assert timeout == 10


def test_slack_http_error_does_not_expose_webhook(monkeypatch):
    webhook_url = "https://hooks.slack.invalid/private-token"

    def fail_request(*args, **kwargs):
        raise HTTPError(webhook_url, 500, "failed", {}, None)

    monkeypatch.setattr(lambda_function, "urlopen", fail_request)

    with pytest.raises(RuntimeError, match="HTTP 500") as error:
        lambda_function.send_slack_report(
            webhook_url, [], {"findings": 0, "to_review": 0, "deleted": 0, "errors": 0}
        )
    assert webhook_url not in str(error.value)


def test_sns_failure_does_not_skip_slack_delivery(monkeypatch):
    slack_reports = []

    class BrokenSnsClient:
        def publish(self, **kwargs):
            raise ClientError({"Error": {"Code": "ServiceUnavailable"}}, "Publish")

    monkeypatch.setattr(lambda_function, "REGIONS", [])
    monkeypatch.setattr(lambda_function, "SCANNERS", [])
    monkeypatch.setenv("SNS_TOPIC_ARN", f"arn:aws:sns:{REGION}:123456789012:reports")
    monkeypatch.setenv("JANITOR_SEND_EMPTY_REPORT", "true")
    webhook_url = "https://hooks.slack.invalid/example"
    monkeypatch.setenv("JANITOR_SLACK_URL", webhook_url)
    monkeypatch.setattr(
        lambda_function.boto3,
        "client",
        lambda *args, **kwargs: BrokenSnsClient(),
    )
    monkeypatch.setattr(
        lambda_function,
        "send_slack_report",
        lambda url, findings, summary: slack_reports.append(url),
    )

    with pytest.raises(RuntimeError, match="SNS"):
        lambda_function.lambda_handler({}, None)

    assert slack_reports == [webhook_url]


def test_scanner_failure_is_not_reported_as_success(monkeypatch):
    monkeypatch.setattr(lambda_function, "REGIONS", [REGION])
    monkeypatch.setattr(lambda_function, "SCANNERS", ["ebs_volumes"])

    def fail_scanner(name, region):
        raise RuntimeError("AWS API unavailable")

    monkeypatch.setattr(lambda_function, "run_scanner", fail_scanner)

    with pytest.raises(RuntimeError, match="AWS API unavailable"):
        lambda_function.lambda_handler({}, None)
