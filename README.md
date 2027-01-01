# aws-resource-janitor

A scheduled Lambda that detects unused AWS resources, and sends a report via email and/or Slack.

## How it stays safe

- **Dry run is the default.** Deletion is enabled only when `JANITOR_DRY_RUN=false` and the Lambda
  role has delete permissions.
- **New resources get time.** Resources newer than `min_age_days` (14 by default) are not deleted.
  Elastic IPs have no creation date, so this age check cannot protect them.
- **You can protect resources.** Add the `janitor:keep=true` tag or put the resource ID in
  `allowlist_ids`. The tag value is case-insensitive.
- **Each run has a limit.** It deletes no more than `max_deletions` resources (10 by default),
  starting with the oldest.
- **Some findings are report-only.** Untagged instances, EBS volumes, AMIs, stopped instances, and security
  groups are reported, never deleted.
- **RDS snapshot deletion requires an extra opt-in.** Orphaned manual snapshots are report-only
  unless `JANITOR_DELETE_RDS_SNAPSHOTS=true`.
- **AWS permissions can be a second safeguard.** Give the Lambda role no delete permissions in
  dry-run mode. If deletion is enabled, also add an IAM deny for resources with the keep tag.

## What it checks

| Scanner | Matches | Action |
|---|---|---|
| `ebs_volumes` | volume in `available` state | report only |
| `ebs_snapshots` | older than `snapshot_max_age_days`, source volume gone, not used by an AMI | delete |
| `rds_snapshots` | manual snapshot older than `snapshot_max_age_days` whose database is gone | report only by default |
| `load_balancers` | ALB/NLB with no registered targets or non-forward listener actions | delete |
| `classic_load_balancers` | classic load balancer with no instances | delete |
| `elastic_ips` | Elastic IP not associated with EC2/network interface | release |
| `security_groups` | non-default group with no network interface or security group rule references | report only |
| `amis` | available owned AMI not used to launch any visible EC2 instance | report only |
| `stopped_instances` | stopped for `stopped_days` (14) or more | report only |
| `untagged` | instance missing a tag from `required_tags` | report only |

Elastic IPs have no creation date in the AWS API, so the 14-day grace period can't apply to them.
Releasing an EIP is permanent and the address can't be regained, so use the keep tag on any you rely on.

EBS volumes are report-only because their creation date does not indicate how long they have been
unattached. Their reports show an unknown age because the time since detachment is unknown.
EBS snapshots remain eligible for deletion under the snapshot scanner's rules.

An orphaned manual RDS snapshot may be the only remaining backup of a deleted database. Review it
before enabling deletion. Deletion requires `JANITOR_DELETE_RDS_SNAPSHOTS=true` as well as
`JANITOR_DRY_RUN=false` and the appropriate IAM permission; age, keep tags, allowlists, and the
per-run deletion limit still apply.

Security group findings are candidates for review, not proof that a group is unused. The scanner
does not check launch templates, service configurations, or references outside the groups visible
to the scan. Security groups have no creation date in the API, so their age is unknown.

It reports only available images owned by the account and never deregisters them or deletes
their snapshots. The minimum age and keep-tag/allowlist rules still apply to findings.

## Report

Email and Slack use the same plain-text report. Here is an example format:

```
aws-resource-janitor report (dry run, nothing was deleted)

report     ebs_volume         vol-0a1b2c3d4e5f67890
           Unattached 500 GB gp3 volume (time since detachment unknown) (age unknown)
protected  ebs_volume         vol-0prod1234567890ab
           Unattached 1000 GB gp3 volume (time since detachment unknown) (age unknown)
too_new    load_balancer      arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/staging-tmp/50dc6c495c0c9188
           application load balancer 'staging-tmp' has no registered targets (3 days old)
report     untagged_instance  i-0123456789abcdef0
           Missing required tags: owner (45 days old)

4 findings, 1 to review, 0 deleted, 0 errors
```

## Deploying

Use a test AWS account first. In the AWS console:

1. Create a Lambda execution role that trusts `lambda.amazonaws.com`. Attach the
   `AWSLambdaBasicExecutionRole` managed policy for logs and add the read permissions listed below.
   Do not add delete permissions while testing.
2. Create a Python 3.14 Lambda, choose that role, and copy `src/lambda_function.py` into a file
   named `lambda_function.py` in the Lambda code editor. Set the handler to
   `lambda_function.lambda_handler`, timeout to 5 minutes, and memory to 256 MB. Deploy the code.
3. Set `JANITOR_DRY_RUN=true` in the Lambda environment variables. Configure any other settings below,
   then run a test invocation and check its summary in CloudWatch Logs.
4. To run it on a schedule, add an EventBridge rule as a Lambda trigger. For example,
   `cron(0 9 ? * MON *)` runs every Monday at 09:00 UTC. Make sure the rule can invoke the Lambda.
5. To receive reports, configure SNS and/or Slack as described below.

The role needs these read actions on `*` for the default scanners:

```
ec2:DescribeVolumes
ec2:DescribeSnapshots
ec2:DescribeImages
ec2:DescribeInstances
ec2:DescribeAddresses
ec2:DescribeSecurityGroups
ec2:DescribeNetworkInterfaces
elasticloadbalancing:DescribeLoadBalancers
elasticloadbalancing:DescribeTargetGroups
elasticloadbalancing:DescribeTargetHealth
elasticloadbalancing:DescribeListeners
elasticloadbalancing:DescribeRules
elasticloadbalancing:DescribeTags
rds:DescribeDBInstances
rds:DescribeDBSnapshots
```

### Settings

Set these Lambda environment variables as strings.

| Variable | What it controls | Default |
|---|---|---|
| `JANITOR_REGIONS` | AWS regions to scan | Lambda's AWS region |
| `JANITOR_SCANNERS` | Resource checks to run, using the names in the table above | All supported checks |
| `JANITOR_MIN_AGE_DAYS` | Minimum resource age before deletion | `14` |
| `JANITOR_SNAPSHOT_MAX_AGE_DAYS` | Minimum snapshot age before deletion | `90` |
| `JANITOR_STOPPED_DAYS` | How long an instance must be stopped before it is reported | `14` |
| `JANITOR_MAX_DELETIONS` | Maximum deletions in one run | `10` |
| `JANITOR_ALLOWLIST_IDS` | Resource IDs that should never be deleted; a trailing `*` matches a prefix | Empty |
| `JANITOR_REQUIRED_TAGS` | Tags expected on EC2 instances | `owner` |
| `JANITOR_DRY_RUN` | Report only, unless set to `false` | `true` |
| `JANITOR_DELETE_RDS_SNAPSHOTS` | Allow eligible orphaned RDS snapshot deletion when dry run is off | `false` |
| `JANITOR_SEND_EMPTY_REPORT` | Send reports even when there are no findings; set to `true` to enable | `false` |
| `SNS_TOPIC_ARN` | SNS topic for reports | Empty |
| `JANITOR_SLACK_URL` | Slack Incoming Webhook URL | Empty |

Use non-negative whole numbers for the age and deletion limits. Separate multiple values with commas:
for example, set `JANITOR_REGIONS` to `us-east-1,eu-west-1` to scan both regions.

### Reports and alerts

For email reports, create an SNS topic in the Lambda's region, subscribe an email address, and
confirm the subscription. Set `SNS_TOPIC_ARN` to the topic ARN and allow the Lambda role
`sns:Publish` on that topic. By default, neither SNS nor Slack receives a report when there are no
findings. Set `JANITOR_SEND_EMPTY_REPORT=true` to send an empty report as a heartbeat. The summary
is still written to CloudWatch Logs either way.

For Slack, create an Incoming Webhook and set `JANITOR_SLACK_URL` to its full URL in the Lambda
environment variables. Anyone who can read or change the Lambda configuration may be able to use
that URL to post to your Slack channel, so limit access to the function settings. The URL is stored
encrypted at rest by Lambda.

### Enabling deletion

Review dry-run reports first. To allow deletion, grant the Lambda role only the actions and
resource ARNs needed for the scanners you use, then set `JANITOR_DRY_RUN=false`:
RDS snapshot deletion also requires the separate opt-in described above.

| IAM action | Resource ARN pattern (replace `ACCOUNT_ID`) |
|---|---|
| `ec2:DeleteSnapshot` | `arn:aws:ec2:*:ACCOUNT_ID:snapshot/*` |
| `ec2:ReleaseAddress` | `arn:aws:ec2:*:ACCOUNT_ID:elastic-ip/*` |
| `elasticloadbalancing:DeleteLoadBalancer` | `arn:aws:elasticloadbalancing:*:ACCOUNT_ID:loadbalancer/*` |
| `rds:DeleteDBSnapshot` | `arn:aws:rds:*:ACCOUNT_ID:snapshot:*` |

These ARN patterns are for the standard AWS partition; adjust them for other partitions. Add this
explicit deny to the role's IAM policy as an additional protection for the keep tag:

```json
{
  "Effect": "Deny",
  "Action": [
    "ec2:DeleteSnapshot",
    "ec2:ReleaseAddress",
    "elasticloadbalancing:DeleteLoadBalancer",
    "rds:DeleteDBSnapshot"
  ],
  "Resource": "*",
  "Condition": {
    "StringEqualsIgnoreCase": {
      "aws:ResourceTag/janitor:keep": "true"
    }
  }
}
```

This is a policy statement, not a complete policy. Check AWS IAM documentation for tag-condition
support for each action. The Lambda's own keep-tag and allowlist checks remain important.
