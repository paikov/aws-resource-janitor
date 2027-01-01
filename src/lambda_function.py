# Find AWS resources that look unused and report or remove them.

import json
import os
import re
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import boto3
from botocore.exceptions import BotoCoreError, ClientError

ALL_SCANNERS = [
    "ebs_volumes",
    "ebs_snapshots",
    "amis",
    "load_balancers",
    "classic_load_balancers",
    "elastic_ips",
    "security_groups",
    "rds_snapshots",
    "stopped_instances",
    "untagged",
]


def split(text):
    # Split a comma-separated setting into a list of values.
    items = []
    for item in text.split(","):
        if item.strip() != "":
            items.append(item.strip())
    return items


def dry_run_enabled(value):
    # Only turn off dry run when the setting clearly says "false".
    return value.strip().lower() != "false"


def rds_snapshot_deletion_enabled():
    return os.environ.get("JANITOR_DELETE_RDS_SNAPSHOTS", "false").strip().lower() == "true"


REGIONS = split(os.environ.get("JANITOR_REGIONS", os.environ.get("AWS_REGION", "us-east-1")))
SCANNERS = split(os.environ.get("JANITOR_SCANNERS", ",".join(ALL_SCANNERS)))
MIN_AGE_DAYS = int(os.environ.get("JANITOR_MIN_AGE_DAYS", "14"))
SNAPSHOT_MAX_AGE_DAYS = int(os.environ.get("JANITOR_SNAPSHOT_MAX_AGE_DAYS", "90"))
STOPPED_DAYS = int(os.environ.get("JANITOR_STOPPED_DAYS", "14"))
DRY_RUN = dry_run_enabled(os.environ.get("JANITOR_DRY_RUN", "true"))
MAX_DELETIONS = int(os.environ.get("JANITOR_MAX_DELETIONS", "10"))
ALLOWLIST_IDS = split(os.environ.get("JANITOR_ALLOWLIST_IDS", ""))
REQUIRED_TAGS = split(os.environ.get("JANITOR_REQUIRED_TAGS", "owner"))
KEEP_TAG = "janitor:keep"

DELETABLE_TYPES = {
    "ebs_snapshot",
    "load_balancer",
    "classic_lb",
    "elastic_ip",
    "rds_snapshot",
}

for scanner_name in SCANNERS:
    if scanner_name not in ALL_SCANNERS:
        raise ValueError("Unknown scanner " + scanner_name)


def tags_to_dict(tag_list):
    # Turn AWS's list of tags into a dictionary for easier lookups.
    tags = {}
    for tag in tag_list or []:
        tags[tag["Key"]] = tag["Value"]
    return tags


def age_in_days(created):
    # Return the age of a resource as a whole number of days.
    return (datetime.now(UTC) - created).days


def make_finding(resource_type, resource_id, region, reason, age_days, tags):
    # Build the same finding structure for every scanner.
    return {
        "type": resource_type,
        "id": resource_id,
        "region": region,
        "reason": reason,
        "age_days": age_days,
        "tags": tags,
        "verdict": "report",  # report, protected or too_new
    }


def get_pages(client, operation_name, **request_options):
    # AWS can return large results in separate pages.
    paginator = client.get_paginator(operation_name)
    # Pass options such as Filters to the AWS request.
    pages = paginator.paginate(**request_options)
    return pages


def find_volumes(region):
    # Find EBS volumes that are not attached to an instance.
    ec2 = boto3.client("ec2", region_name=region)
    findings = []
    pages = get_pages(
        ec2, "describe_volumes", Filters=[{"Name": "status", "Values": ["available"]}]
    )
    for page in pages:
        for volume in page["Volumes"]:
            reason = (
                f"Unattached {volume['Size']} GB {volume['VolumeType']} volume "
                "(time since detachment unknown)"
            )
            findings.append(
                make_finding(
                    "ebs_volume",
                    volume["VolumeId"],
                    region,
                    reason,
                    None,
                    tags_to_dict(volume.get("Tags")),
                )
            )
    return findings


def find_snapshots(region):
    # Find old snapshots whose volume and AMI are both gone.
    ec2 = boto3.client("ec2", region_name=region)

    existing_volumes = []
    for page in get_pages(ec2, "describe_volumes"):
        for volume in page["Volumes"]:
            existing_volumes.append(volume["VolumeId"])

    # Keep snapshots that are still used by one of our AMIs.
    used_by_amis = []
    for page in get_pages(ec2, "describe_images", Owners=["self"]):
        for image in page["Images"]:
            for mapping in image.get("BlockDeviceMappings", []):
                if "Ebs" in mapping and "SnapshotId" in mapping["Ebs"]:
                    used_by_amis.append(mapping["Ebs"]["SnapshotId"])

    findings = []
    for page in get_pages(ec2, "describe_snapshots", OwnerIds=["self"]):
        for snapshot in page["Snapshots"]:
            age_days = age_in_days(snapshot["StartTime"])
            if age_days < SNAPSHOT_MAX_AGE_DAYS:
                continue
            if snapshot["VolumeId"] in existing_volumes:
                continue
            if snapshot["SnapshotId"] in used_by_amis:
                continue
            reason = (
                f"{age_days}-day-old {snapshot['VolumeSize']} GB snapshot, "
                "volume deleted and no AMI uses it"
            )
            findings.append(
                make_finding(
                    "ebs_snapshot",
                    snapshot["SnapshotId"],
                    region,
                    reason,
                    age_days,
                    tags_to_dict(snapshot.get("Tags")),
                )
            )
    return findings


def find_amis(region):
    # Find owned AMIs that no visible instance was launched from.
    ec2 = boto3.client("ec2", region_name=region)
    instance_image_ids = set()
    for page in get_pages(ec2, "describe_instances"):
        for reservation in page["Reservations"]:
            for instance in reservation["Instances"]:
                if "ImageId" in instance:
                    instance_image_ids.add(instance["ImageId"])

    findings = []
    pages = get_pages(
        ec2,
        "describe_images",
        Owners=["self"],
        Filters=[{"Name": "state", "Values": ["available"]}],
    )
    for page in pages:
        for image in page["Images"]:
            if image["ImageId"] in instance_image_ids:
                continue
            created = datetime.fromisoformat(image["CreationDate"])
            findings.append(
                make_finding(
                    "ami",
                    image["ImageId"],
                    region,
                    "No visible EC2 instance was launched from this AMI",
                    age_in_days(created),
                    tags_to_dict(image.get("Tags")),
                )
            )
    return findings


def has_non_forward_action(actions):
    # "forward" sends visitors to targets. Other actions can work without any targets.
    for action in actions:
        if action.get("Type") != "forward":
            return True
    return False


def does_more_than_forward(elb, load_balancer):
    # Listeners receive the traffic, so check what each one does with it.
    arn = load_balancer["LoadBalancerArn"]
    for listener_page in get_pages(elb, "describe_listeners", LoadBalancerArn=arn):
        for listener in listener_page["Listeners"]:
            if has_non_forward_action(listener["DefaultActions"]):
                return True

            # Only application load balancers have extra rules.
            if load_balancer["Type"] != "application":
                continue

            listener_arn = listener["ListenerArn"]
            for rule_page in get_pages(elb, "describe_rules", ListenerArn=listener_arn):
                for rule in rule_page["Rules"]:
                    if has_non_forward_action(rule["Actions"]):
                        return True
    return False


def find_load_balancers(region):
    # Find load balancers with no registered targets or targetless listener actions.
    elb = boto3.client("elbv2", region_name=region)
    findings = []
    for page in get_pages(elb, "describe_load_balancers"):
        for load_balancer in page["LoadBalancers"]:
            arn = load_balancer["LoadBalancerArn"]

            has_targets = False
            group_pages = get_pages(elb, "describe_target_groups", LoadBalancerArn=arn)
            # A target on any page means the load balancer is in use.
            for group_page in group_pages:
                for group in group_page["TargetGroups"]:
                    health = elb.describe_target_health(TargetGroupArn=group["TargetGroupArn"])
                    if health["TargetHealthDescriptions"]:
                        has_targets = True
            if has_targets:
                continue

            # It may still be in use, for example to redirect visitors.
            if does_more_than_forward(elb, load_balancer):
                continue

            tag_info = elb.describe_tags(ResourceArns=[arn])["TagDescriptions"][0]
            reason = (
                f"{load_balancer['Type']} load balancer "
                f"'{load_balancer['LoadBalancerName']}' has no targets"
            )
            findings.append(
                make_finding(
                    "load_balancer",
                    arn,
                    region,
                    reason,
                    age_in_days(load_balancer["CreatedTime"]),
                    tags_to_dict(tag_info["Tags"]),
                )
            )
    return findings


def find_classic_load_balancers(region):
    # Find classic load balancers that have no instances attached.
    elb = boto3.client("elb", region_name=region)
    findings = []
    for page in get_pages(elb, "describe_load_balancers"):
        for load_balancer in page["LoadBalancerDescriptions"]:
            if load_balancer["Instances"]:
                continue
            name = load_balancer["LoadBalancerName"]
            tag_info = elb.describe_tags(LoadBalancerNames=[name])["TagDescriptions"][0]
            findings.append(
                make_finding(
                    "classic_lb",
                    name,
                    region,
                    f"Classic load balancer '{name}' has no instances",
                    age_in_days(load_balancer["CreatedTime"]),
                    tags_to_dict(tag_info["Tags"]),
                )
            )
    return findings


def find_elastic_ips(region):
    # Find Elastic IP addresses that are not associated with a resource.
    ec2 = boto3.client("ec2", region_name=region)
    findings = []
    for address in ec2.describe_addresses()["Addresses"]:
        if "AssociationId" in address or "AllocationId" not in address:
            continue
        # AWS doesn't provide the allocation date, so we can't check its age.
        findings.append(
            make_finding(
                "elastic_ip",
                address["AllocationId"],
                region,
                f"Elastic IP {address['PublicIp']} is not associated with anything",
                None,
                tags_to_dict(address.get("Tags")),
            )
        )
    return findings


def find_security_groups(region):
    # Find non-default groups with no visible network interface or rule references.
    ec2 = boto3.client("ec2", region_name=region)
    security_groups = []
    referenced_group_ids = set()

    pages = get_pages(ec2, "describe_security_groups")
    for page in pages:
        for group in page["SecurityGroups"]:
            security_groups.append(group)
            inbound_rules = group.get("IpPermissions", [])
            outbound_rules = group.get("IpPermissionsEgress", [])
            for rule in inbound_rules + outbound_rules:
                for referenced_group in rule.get("UserIdGroupPairs", []):
                    if "GroupId" in referenced_group:
                        referenced_group_ids.add(referenced_group["GroupId"])

    attached_group_ids = set()
    pages = get_pages(ec2, "describe_network_interfaces")
    for page in pages:
        for interface in page["NetworkInterfaces"]:
            for group in interface.get("Groups", []):
                attached_group_ids.add(group["GroupId"])

    findings = []
    for group in security_groups:
        group_id = group["GroupId"]
        if group["GroupName"] == "default":
            continue
        if group_id in attached_group_ids or group_id in referenced_group_ids:
            continue
        reason = (
            f"Security group '{group['GroupName']}' has no network interface or rule references"
        )
        findings.append(
            make_finding(
                "security_group",
                group_id,
                region,
                reason,
                None,
                tags_to_dict(group.get("Tags")),
            )
        )
    return findings


def find_rds_snapshots(region):
    # Find old manual snapshots whose database has been deleted.
    rds = boto3.client("rds", region_name=region)

    existing_databases = []
    for page in get_pages(rds, "describe_db_instances"):
        for database in page["DBInstances"]:
            existing_databases.append(database["DBInstanceIdentifier"])

    findings = []
    pages = get_pages(rds, "describe_db_snapshots", SnapshotType="manual")
    for page in pages:
        for snapshot in page["DBSnapshots"]:
            if "SnapshotCreateTime" not in snapshot:
                continue  # still being created
            age_days = age_in_days(snapshot["SnapshotCreateTime"])
            if age_days < SNAPSHOT_MAX_AGE_DAYS:
                continue
            if snapshot["DBInstanceIdentifier"] in existing_databases:
                continue
            reason = (
                f"{age_days}-day-old {snapshot['AllocatedStorage']} GB snapshot, "
                f"database '{snapshot['DBInstanceIdentifier']}' no longer exists"
            )
            findings.append(
                make_finding(
                    "rds_snapshot",
                    snapshot["DBSnapshotIdentifier"],
                    region,
                    reason,
                    age_days,
                    tags_to_dict(snapshot.get("TagList")),
                )
            )
    return findings


def find_stopped_instances(region):
    # Find instances that have been stopped for a long time.
    ec2 = boto3.client("ec2", region_name=region)
    findings = []
    pages = get_pages(
        ec2, "describe_instances", Filters=[{"Name": "instance-state-name", "Values": ["stopped"]}]
    )
    for page in pages:
        for reservation in page["Reservations"]:
            for instance in reservation["Instances"]:
                # AWS includes the stop time in this text rather than a separate field.
                text = instance.get("StateTransitionReason", "")
                match = re.search(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", text)
                if match is None:
                    continue
                stopped_at = datetime.fromisoformat(match.group()).replace(tzinfo=UTC)
                days = age_in_days(stopped_at)
                if days < STOPPED_DAYS:
                    continue
                findings.append(
                    make_finding(
                        "stopped_instance",
                        instance["InstanceId"],
                        region,
                        f"Stopped for {days} days (its volumes are still billed)",
                        days,
                        tags_to_dict(instance.get("Tags")),
                    )
                )
    return findings


def find_untagged(region):
    # Find running or stopped instances missing one of the required tags.
    ec2 = boto3.client("ec2", region_name=region)
    findings = []
    pages = get_pages(
        ec2,
        "describe_instances",
        Filters=[{"Name": "instance-state-name", "Values": ["pending", "running", "stopped"]}],
    )
    for page in pages:
        for reservation in page["Reservations"]:
            for instance in reservation["Instances"]:
                tags = tags_to_dict(instance.get("Tags"))
                missing = []
                for tag_name in REQUIRED_TAGS:
                    if tag_name not in tags:
                        missing.append(tag_name)
                if missing:
                    findings.append(
                        make_finding(
                            "untagged_instance",
                            instance["InstanceId"],
                            region,
                            f"Missing required tags: {', '.join(missing)}",
                            age_in_days(instance["LaunchTime"]),
                            tags,
                        )
                    )
    return findings


def run_scanner(name, region):
    # Run one of the configured scanners in a region.
    if name == "ebs_volumes":
        return find_volumes(region)
    elif name == "ebs_snapshots":
        return find_snapshots(region)
    elif name == "amis":
        return find_amis(region)
    elif name == "load_balancers":
        return find_load_balancers(region)
    elif name == "classic_load_balancers":
        return find_classic_load_balancers(region)
    elif name == "elastic_ips":
        return find_elastic_ips(region)
    elif name == "security_groups":
        return find_security_groups(region)
    elif name == "rds_snapshots":
        return find_rds_snapshots(region)
    elif name == "stopped_instances":
        return find_stopped_instances(region)
    else:
        return find_untagged(region)


def is_protected(finding):
    # Return True when the keep tag or allowlist protects this resource.
    if finding["tags"].get(KEEP_TAG, "").lower() == "true":
        return True
    for pattern in ALLOWLIST_IDS:
        if pattern.endswith("*"):
            # A trailing * means that any ID with this prefix is protected.
            if finding["id"].startswith(pattern[:-1]):
                return True
        elif finding["id"] == pattern:
            return True
    return False


def sort_age(finding):
    if finding["age_days"] is None:
        return 0
    return finding["age_days"]


def decide(findings):
    # Mark findings as protected, too new, or ready to review.
    findings.sort(key=sort_age, reverse=True)
    for finding in findings:
        if is_protected(finding):
            finding["verdict"] = "protected"
        elif finding["age_days"] is not None and finding["age_days"] < MIN_AGE_DAYS:
            finding["verdict"] = "too_new"
        else:
            finding["verdict"] = "report"


def summarize(findings):
    # Count findings and how many still need review.
    to_review = 0
    for finding in findings:
        if finding["verdict"] == "report":
            to_review += 1
    return {
        "findings": len(findings),
        "to_review": to_review,
        "deleted": 0,
        "errors": 0,
    }


def make_text(findings, summary):
    # Format findings as a plain-text message for SNS or Slack.
    if DRY_RUN:
        prefix = "aws-resource-janitor report (dry run, nothing was deleted)"
    else:
        prefix = "aws-resource-janitor report"
    lines = [prefix, ""]
    for finding in findings:
        if finding["age_days"] is None:
            age = "age unknown"
        else:
            age = f"{finding['age_days']} days old"
        lines.append(
            finding["verdict"].ljust(10) + " " + finding["type"].ljust(18) + " " + finding["id"]
        )
        lines.append(f"           {finding['reason']} ({age})")
    lines.append("")
    lines.append(
        f"{summary['findings']} findings, {summary['to_review']} to review, "
        f"{summary['deleted']} deleted, {summary['errors']} errors"
    )
    return "\n".join(lines)


def delete_finding(finding, region):
    # Delete one finding using the AWS service that owns the resource.
    if finding["type"] == "rds_snapshot" and not rds_snapshot_deletion_enabled():
        raise ValueError("RDS snapshot deletion is not enabled")
    client = None
    if finding["type"] in ("ebs_snapshot", "elastic_ip"):
        client = boto3.client("ec2", region_name=region)
    elif finding["type"] in ("load_balancer", "classic_lb"):
        client = boto3.client(
            "elb" if finding["type"] == "classic_lb" else "elbv2", region_name=region
        )
    elif finding["type"] == "rds_snapshot":
        client = boto3.client("rds", region_name=region)

    if finding["type"] == "ebs_snapshot":
        client.delete_snapshot(SnapshotId=finding["id"])
    elif finding["type"] == "elastic_ip":
        client.release_address(AllocationId=finding["id"])
    elif finding["type"] == "load_balancer":
        client.delete_load_balancer(LoadBalancerArn=finding["id"])
    elif finding["type"] == "classic_lb":
        client.delete_load_balancer(LoadBalancerName=finding["id"])
    elif finding["type"] == "rds_snapshot":
        client.delete_db_snapshot(DBSnapshotIdentifier=finding["id"])
    else:
        raise ValueError("Finding type is not deletable: " + finding["type"])


def delete_eligible(findings):
    # Delete eligible findings, unless this run is still in dry-run mode.
    deleted = 0
    errors = 0
    if DRY_RUN:
        return deleted, errors

    for finding in findings:
        if deleted >= MAX_DELETIONS:
            break
        if finding["verdict"] != "report" or finding["type"] not in DELETABLE_TYPES:
            continue
        if finding["type"] == "rds_snapshot" and not rds_snapshot_deletion_enabled():
            continue
        try:
            delete_finding(finding, finding["region"])
            finding["verdict"] = "deleted"
            deleted += 1
        except (BotoCoreError, ClientError) as error:
            finding["verdict"] = "error"
            finding["reason"] = str(error)
            errors += 1
    return deleted, errors


def lambda_handler(event, context):
    # Scan configured regions, then report what was found.
    findings = []
    for region in REGIONS:
        for name in SCANNERS:
            findings.extend(run_scanner(name, region))

    decide(findings)
    deleted, errors = delete_eligible(findings)

    summary = summarize(findings)
    summary["deleted"] = deleted
    summary["errors"] = errors
    print("summary:", summary)

    send_empty_report = os.environ.get("JANITOR_SEND_EMPTY_REPORT", "false").strip().lower()
    if not findings and send_empty_report != "true":
        return summary

    delivery_errors = []
    topic_arn = os.environ.get("SNS_TOPIC_ARN")
    if topic_arn:
        try:
            boto3.client("sns").publish(
                TopicArn=topic_arn,
                Subject="aws-resource-janitor: " + str(summary["findings"]) + " findings",
                Message=make_text(findings, summary),
            )
        except (BotoCoreError, ClientError):
            delivery_errors.append("SNS")
    slack_webhook_url = os.environ.get("JANITOR_SLACK_URL")
    if slack_webhook_url:
        try:
            send_slack_report(slack_webhook_url, findings, summary)
        except (BotoCoreError, ClientError, RuntimeError):
            delivery_errors.append("Slack")
    if delivery_errors:
        raise RuntimeError("Report delivery failed for: " + ", ".join(delivery_errors))
    return summary


def send_slack_report(webhook_url, findings, summary):
    # This URL can post to Slack, so keep it out of logs and error messages.
    message = make_text(findings, summary)
    request = Request(
        webhook_url,
        data=json.dumps({"text": message}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urlopen(request, timeout=10) as response:
            if response.status != 200:
                raise RuntimeError(f"Slack webhook returned HTTP {response.status}")
    except HTTPError as error:
        raise RuntimeError(f"Slack webhook returned HTTP {error.code}") from None
    except URLError:
        raise RuntimeError("Could not connect to the Slack webhook") from None
