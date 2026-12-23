# canarykeys

Decoy AWS access keys that send you an email when someone tries them.

Whoever gets into a server, a CI runner or a laptop looks for cloud credentials early: `~/.aws/credentials`, `.env` files, old scripts, CI variables. A canary key is a real access key that belongs to an IAM user that can do nothing. You leave it where a real key would be. Nobody has a reason to use it, so the first time it is used, even just to ask AWS "whose key is this?", you get an email saying which key it was, where you had put it, and the IP address and tool that used it.

I built this to learn the CloudTrail → EventBridge → Lambda chain end to end, and to have an alarm on my own lab machines.

```
key used (any AWS call) → CloudTrail → EventBridge rule → Lambda → SNS → email
```

## What it does

- `canarykeys create` makes the canary: an IAM user under a dedicated path (`/automation/` by default), an inline policy that denies everything, a tag that records where the key is going to be planted, and an access key. The key is written as an AWS credentials file, a `.env` file or JSON, readable only by you (mode 600), or printed once.
- The Terraform in [terraform/](terraform/) sets up the alert chain: an EventBridge rule for any call made by a user under that path, read-only calls included, a Lambda that writes the alert, and an SNS topic that emails it. By default it also creates the CloudTrail trail that EventBridge needs.
- A second rule in `us-east-1` forwards events to the region where the alerts live, because that is where AWS records calls to the global STS endpoint, the usual first call made with a stolen key.
- `canarykeys check` asks AWS when each canary key was last used. It is slower (AWS updates it with a delay of hours) but it does not depend on the alert chain, so it also catches calls in regions without a rule.
- `canarykeys list` shows the canaries and where each one was planted; `canarykeys delete` removes one, and refuses to touch any user it did not create.

## Requirements

- Python 3.9 or newer (CI runs 3.9 and 3.13) and boto3
- Terraform 1.5 or newer, or OpenTofu
- An AWS account where you can create IAM users and the resources above. The permissions the CLI needs are in [docs/iam-policy.md](docs/iam-policy.md).

```
git clone https://github.com/ele404/canarykeys.git
cd canarykeys
pip install -r requirements.txt
```

## Setup

1. Build the Lambda package and deploy the alert chain (it needs your AWS credentials, not the canary's):

   ```
   python -m canarykeys build-lambda -o terraform/examples/complete/lambda.zip
   cd terraform/examples/complete
   cp terraform.tfvars.example terraform.tfvars    # set alert_email and home_region
   terraform init
   terraform apply
   ```

   AWS sends a confirmation link to `alert_email`: click it, or no alert will reach you. If the account already has a CloudTrail trail that logs read and write management events, set `create_trail = false`; a second trail is billed.

2. Create a canary, naming it like something that belongs where it will go:

   ```
   cd ../../..
   mkdir -m 700 ~/canary      # outside this checkout: the file holds a real key
   python -m canarykeys create jenkins-backup --planted-in "jenkins01: /var/lib/jenkins/.aws/credentials" --out ~/canary/decoy-credentials
   ```

3. Put the file in place, then test the whole chain once:

   ```
   AWS_SHARED_CREDENTIALS_FILE=~/canary/decoy-credentials aws sts get-caller-identity --region us-east-1
   ```

   Run it in a shell with no other AWS credentials in the environment (`AWS_ACCESS_KEY_ID`, `AWS_PROFILE`), or the CLI uses those instead. The call works, because `GetCallerIdentity` needs no permissions and an explicit deny does not block it, and the email arrives, usually within a few minutes. Then delete the local copy of the decoy.

| Command | What it does |
|---|---|
| `create NAME --planted-in WHERE` | create a canary; `--format credentials\|env\|json`, `--out FILE` (mode 600, `--force` to overwrite), `--file-region`, `--file-profile` |
| `list` | canaries under the path and where they are planted |
| `check` | which canary keys AWS has seen used; exit code 1 if any |
| `delete NAME` | delete a canary and its keys |
| `build-lambda [-o FILE]` | build the Lambda zip for Terraform (default `lambda.zip`) |

`create`, `list`, `check` and `delete` accept `--profile` (AWS CLI profile) and `--path` (default `/automation/`; it must match `canary_path` in Terraform). Exit codes: 0 fine, 1 `check` found a used key, 2 error.

## Example

```
$ python -m canarykeys create jenkins-backup --planted-in "jenkins01: /var/lib/jenkins/.aws/credentials" --out ~/canary/decoy-credentials
Created arn:aws:iam::123456789012:user/automation/jenkins-backup
Access key AKIAIOSFODNN7EXAMPLE written to /home/me/canary/decoy-credentials (credentials, mode 600).
Test the alert once it is planted: use the key for 'aws sts get-caller-identity' and wait for the email.

$ python -m canarykeys list
jenkins-backup                 jenkins01: /var/lib/jenkins/.aws/credentials
gitlab-deploy                  repo infra/legacy-scripts, file .env

$ python -m canarykeys check
unused   jenkins-backup key AKIAIOSFODNN7EXAMPLE (Active)
USED     gitlab-deploy key AKIAI44QH8DHBEXAMPLE last used 2026-12-19 10:15:00+00:00 (sts, us-east-1). Planted in: repo infra/legacy-scripts, file .env
1 canary key(s) used.
```

The email that arrived when `gitlab-deploy` was used:

```
Subject: Canary key used: gitlab-deploy (sts:GetCallerIdentity)

A canary credential was used. Nobody should ever use it: whoever did found it where
it was planted. Treat that place as compromised.

Canary:      gitlab-deploy (arn:aws:iam::123456789012:user/automation/gitlab-deploy)
Planted in:  repo infra/legacy-scripts, file .env
Access key:  AKIAI44QH8DHBEXAMPLE
Call:        sts:GetCallerIdentity in us-east-1, allowed
From:        203.0.113.45
User agent:  TruffleHog
Time:        2026-12-19T10:14:58Z
Event ID:    1b5b7a6c-3c3f-4e0a-9d63-5f4e2a0d8c11

What to do now:
  1. Find out who had access to the place in 'Planted in' and since when.
  2. Rotate the real secrets stored in the same place: the attacker has them too.
  3. Search CloudTrail for other calls from the same IP address and user agent.
  4. Keep the canary: deleting it tells the attacker they were seen.
```

The output above comes from a run against [moto](https://github.com/getmoto/moto), an AWS emulator, with the key IDs replaced by the examples from the AWS documentation. moto does not record when a key is used, so the `USED` line comes from giving `check` a last-used date, and the email from sending the Lambda a sample CloudTrail event.

## Where to put them

Places where a real key could plausibly be and where nobody legitimate would use it: the credentials file of a service account on a server, the `.env` of an old project in a private repository, a CI/CD variable that no job reads, a backup folder, a "break glass" entry in a shared password vault. One canary per place, so the alert tells you which place leaked.

Not in public repositories: scanners try every key pushed to GitHub within minutes, and AWS itself attaches a quarantine policy to keys it finds there, so the alert tells you nothing you did not know.

## Cost

Close to zero. EventBridge rules on AWS service events, the Lambda and SNS email fit in the free tiers for this volume. The first trail that logs management events is free; you pay a few cents a month to store its log files in S3 (kept 90 days by default). A second trail with management events is billed per event, which is why `create_trail` exists. The trail bucket uses S3-managed encryption instead of a KMS key for the same reason.

## Taking it down

1. `python -m canarykeys list`, then `python -m canarykeys delete NAME` for each canary: the key stops existing, so a forgotten copy of the decoy is harmless.
2. Remove the decoy files from where you planted them.
3. `terraform destroy` in `terraform/examples/complete` (topic, Lambda, rules and, if this configuration created it, the trail).

In this order, a decoy used while you are removing things still raises an alert.

## Tests

```
pip install -r requirements-dev.txt
python -m unittest discover -v
```

The tests check the alert text (including hostile input in the user agent), the Lambda handler end to end with moto (tags read from IAM, message published to SNS), the CLI against moto (deny-all policy, tags, file permissions, refusing to overwrite or to delete real users, cleanup when something fails halfway), the reproducible Lambda zip, and that the Terraform and the Python agree on the path, the handler and the rule state. The Terraform is checked with `terraform validate`, tflint, tfsec and checkov, and I applied the complete example to moto (20 resources) and tested the event pattern against events from canaries, real users, assumed roles and look-alike paths.

## Layout

```
canarykeys/
  manage.py       create, list, check, delete the canary users (boto3)
  decoys.py       the decoy file formats
  alert.py        the Lambda: builds the alert and publishes it to SNS
  cli.py          options and exit codes
terraform/
  modules/alerts      SNS, Lambda, EventBridge rule, optional CloudTrail trail
  modules/forwarder   forwards events from another region to the alerts region
  examples/complete   alerts in one region plus forwarding from us-east-1
docs/             how it works, IAM permissions, responsible use
tests/
```

## Limitations

- Calls are seen in the regions that have a rule: the home region and `us-east-1`. A call made in another region (for example `aws s3 ls --region ap-south-1`) gets no email unless you add a forwarder for that region; `check` still reports it, hours later.
- Minutes, not seconds: CloudTrail delivers events to EventBridge with a delay.
- An attacker who knows about canary tokens can find out which AWS account a key belongs to without calling that account, and some will not touch keys that look like decoys. A canary only works as well as the place it is planted.
- Every user under the canary path raises alerts, so no real user can live there. `list` marks users in the path that this tool did not create.
- If the email subscription is not confirmed, alerts are only in the Lambda's log.

More in [docs/how-it-works.md](docs/how-it-works.md).

## Responsible use

Plant canaries only in systems you own or administer, or where you have written permission. They are real credentials of your account: keep the decoy files out of anything that is not the place you chose, and remember that alerts contain the IP addresses of whoever used them. This is a detection tool, built for study and for my own lab; it does not attack anyone and should not be used to trap third parties. See [docs/responsible-use.md](docs/responsible-use.md). The author takes no responsibility for misuse.

## License

MIT, see [LICENSE](LICENSE). Provided as is, without warranty.
