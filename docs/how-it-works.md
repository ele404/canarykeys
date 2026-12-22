# How it works

```
attacker finds the decoy file
  └─ any AWS call with the key, allowed or denied
       └─ CloudTrail records it in the region the call went to
            └─ EventBridge rule: is the caller a user under /automation/ ?
                 └─ Lambda: reads where the key was planted, writes the alert
                      └─ SNS topic → email
```

## The canary user

`canarykeys create` makes an IAM user with three properties.

**It lives under a dedicated path**, `/automation/` by default. The EventBridge rule matches the caller's ARN by prefix (`arn:aws:iam::<account>:user/automation/`), so any user under that path raises alerts, now or later, without changing the rule. The trailing slash matters: `/automation-old/` does not match. The path and the user name are part of the ARN, and the ARN is the first thing `aws sts get-caller-identity` prints, so both should look like something that belongs on the machine where the key is planted. A path called `/canary/` would give the game away.

**It can do nothing.** An inline policy denies every action on every resource. An explicit deny wins over any allow, so even if someone later attaches a policy to the user by mistake, the key stays useless. One call still works: `sts:GetCallerIdentity` needs no permissions and cannot be denied. That is fine, because it is still recorded by CloudTrail, and it is the first call most people and tools make with a key they found.

**It remembers where it was planted.** The tag `canarykeys:planted-in` holds the text given with `--planted-in`, and the Lambda copies it into the alert. Keeping it on the user means there is no database to maintain: the alert chain reads it from IAM when it needs it. Two more tags, `canarykeys:canary=true` and `canarykeys:created`, mark the user as made by this tool.

The secret key is shown or written once and never stored anywhere else. If writing the decoy file fails, the user is deleted again, so there are no canaries that were never planted. If any step of the creation fails, whatever was created is removed.

## CloudTrail and EventBridge

EventBridge receives API calls only through CloudTrail, and only if the account has a trail that is logging management events. The `alerts` module creates a multi-region trail that logs them (`create_trail = true`), with its own S3 bucket. If the account already has one, set `create_trail = false`, but check that it logs read events too (`ReadWriteType` `All` or `ReadOnly`): a trail that logs only writes never sees `GetCallerIdentity`.

The rule itself needs the state `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`. With the ordinary `ENABLED` state, EventBridge only delivers calls that change something, and a canary used by someone careful may never make one. With this state, reads (`Get*`, `List*`, `Describe*` and calls like `GetCallerIdentity`) are delivered as well, at no extra cost.

The event pattern:

```json
{
  "detail-type": ["AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"],
  "detail": {
    "userIdentity": {
      "arn": [{ "prefix": "arn:aws:iam::123456789012:user/automation/" }]
    }
  }
}
```

Calls that AWS denies are recorded too, with an `errorCode`, so a denied `s3:ListBuckets` raises an alert just like an allowed `GetCallerIdentity`. Console sign-ins are in the pattern for completeness: a canary has no password, so one would mean that someone gave it one. Roles do not match, because a role session's ARN starts with `arn:aws:sts::`, not `arn:aws:iam::...:user/`.

## Regions

CloudTrail records a call in the region the request was sent to, and EventBridge delivers it only to rules in that region. Calls to the global STS endpoint (`sts.amazonaws.com`), and to IAM, are recorded in `us-east-1`. The complete example therefore has:

- the `alerts` module in the home region (default `eu-central-1`): Lambda, SNS topic, rule, trail;
- a `forwarder` module in `us-east-1`: the same pattern, with the home region's default event bus as the target. It is skipped if the home region is `us-east-1`.

A call to a regional endpoint in a third region (`--region ap-south-1`, or an SDK configured for it) is recorded there, and no rule sees it. To cover a region, add a provider and another forwarder in `terraform/examples/complete/main.tf`:

```hcl
provider "aws" {
  alias  = "us_west_2"
  region = "us-west-2"
}

module "forward_us_west_2" {
  source    = "../../modules/forwarder"
  providers = { aws = aws.us_west_2 }

  name_prefix   = var.name_prefix
  home_bus_arn  = module.alerts.event_bus_arn
  event_pattern = module.alerts.event_pattern
}
```

The decoy files help a little: the `.env` format sets `AWS_DEFAULT_REGION=us-east-1`, which SDKs honour, so a tool that loads it calls `us-east-1`. The credentials format has a `region` line because many real credentials files have one, but the AWS CLI and SDKs read the region from `~/.aws/config`, not from there. Whatever region was used, `canarykeys check` reports the key as used, later.

## The Lambda

The function (`canarykeys/alert.py`) receives the EventBridge event, which contains the CloudTrail record. It:

1. reads the tags of the user from IAM (`iam:ListUserTags`, allowed only on users under the canary path). If that fails, the alert is still sent, without the "Planted in" line;
2. builds the subject and the text: which canary, where it was planted, the access key ID, the call and its region, allowed or denied, source IP, user agent, time, CloudTrail event ID, and what to do next;
3. writes one JSON line to its log, so the alert is recorded even if the email is lost;
4. publishes to the SNS topic, which emails the confirmed subscribers.

The user agent, and in theory other fields, are chosen by whoever used the key. Every value is stripped of control characters and cut to a maximum length before it goes into the email, and the subject stays within SNS's 100-character limit.

The function uses only the standard library and boto3, which the Lambda Python runtime already includes, so the package is a zip with one file. `canarykeys build-lambda` builds it with fixed timestamps and permissions: the same code always gives the same zip, so Terraform does not see a change when there is none.

If the Lambda fails or is throttled, EventBridge retries for up to 24 hours (the target's retry policy).

## `check`: a second, independent signal

For every canary, `check` calls `iam:GetAccessKeyLastUsed`, which returns the date, service and region of the last use of each key. AWS updates it with a delay that can be hours, so it is not an alarm. But it does not depend on CloudTrail, EventBridge, the Lambda or the email, and it sees calls in every region. Running it from cron, with exit code 1 when a key was used, covers the gaps of the main chain.

## `delete`

`delete` refuses users that are not under the canary path or do not have the `canarykeys:canary=true` tag: it should never be able to remove a real user because of a typo. It deletes the keys, the inline policies and any attached managed policy, then the user. A managed policy can appear without anyone doing anything: when AWS finds a key in a public repository, it attaches a quarantine policy to the user. If something else is still attached (a group, a password, an MFA device), AWS refuses with `DeleteConflict` and the error says so.

After an alert, keep the canary. Deleting it tells whoever used it that they were seen.

## What a careful attacker can do

Canary tokens are well known, and so are some ways around them. The AWS account ID can be worked out from an access key ID offline, or with `sts:GetAccessKeyInfo`, which is logged in the caller's account, not yours. Lists of the accounts used by public canary token services circulate; that check does not flag keys from your own account, but a key that looks too convenient may still be left alone. In the past researchers also found AWS calls that returned the caller's ARN without being logged by CloudTrail; AWS has closed the ones that were reported. A canary catches the hasty and the automated, which is most of them, and says nothing about the rest.

## Testing

- The Python tests (`python -m unittest discover`) cover the alert text, the Lambda handler with moto (tags from IAM, message on an SNS topic read back through SQS), the CLI and the IAM calls with moto, the decoy formats and the Lambda zip, plus checks that the Terraform and the Python agree on the default path, the path validation, the handler name and the rule state.
- The Terraform passes `validate`, tflint, tfsec and checkov. Skipped checks have the reason next to them in the code.
- I applied the complete example to moto (20 resources, then destroyed), checked the rules and targets in both regions, and ran events from canaries, real users, assumed roles and a look-alike path through the rule's event pattern with moto's matcher. Then I created a canary with the CLI, sent the Lambda an event with its key, and read the resulting message from the SNS topic.
- Not tested: real AWS. The delay of CloudTrail and of `GetAccessKeyLastUsed`, and email delivery, can only be seen there.
