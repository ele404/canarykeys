# Permissions needed

## The CLI

`create`, `list`, `check` and `delete` need these permissions, limited to users under the canary path. Replace `123456789012` with your account ID, and `/automation/` if you use another path.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ManageCanaryUsers",
      "Effect": "Allow",
      "Action": [
        "iam:CreateUser",
        "iam:TagUser",
        "iam:PutUserPolicy",
        "iam:CreateAccessKey",
        "iam:GetUser",
        "iam:ListUserTags",
        "iam:ListAccessKeys",
        "iam:GetAccessKeyLastUsed",
        "iam:DeleteAccessKey",
        "iam:ListUserPolicies",
        "iam:DeleteUserPolicy",
        "iam:ListAttachedUserPolicies",
        "iam:DetachUserPolicy",
        "iam:DeleteUser"
      ],
      "Resource": "arn:aws:iam::123456789012:user/automation/*"
    },
    {
      "Sid": "ListUsers",
      "Effect": "Allow",
      "Action": "iam:ListUsers",
      "Resource": "*"
    }
  ]
}
```

What each command uses:

| Command | Calls |
|---|---|
| `create` | `CreateUser` (with tags, so also `TagUser`), `PutUserPolicy`, `CreateAccessKey`; on failure the delete calls below |
| `list` | `ListUsers`, `ListUserTags` |
| `check` | `ListUsers`, `ListUserTags`, `ListAccessKeys`, `GetAccessKeyLastUsed` |
| `delete` | `GetUser`, `ListUserTags`, `ListAccessKeys`, `DeleteAccessKey`, `ListUserPolicies`, `DeleteUserPolicy`, `ListAttachedUserPolicies`, `DetachUserPolicy`, `DeleteUser` |

`list` and `check` alone need only `ListUsers`, `ListUserTags`, `ListAccessKeys` and `GetAccessKeyLastUsed`: that is enough for a cron job that runs `check`.

**This is still an administrator's policy.** The path limit protects real users from mistakes, but whoever has these permissions can create a user under the path with any inline policy and an access key, which is as good as full access to the account. Give it only to people who could already do that. A narrower version would require a deny-all permissions boundary on every user created (condition key `iam:PermissionsBoundary` on `CreateUser` and `PutUserPolicy`); it is on the list of things I would add next.

## Terraform

The complete example creates IAM roles, a Lambda function, an SNS topic, EventBridge rules in two regions and, by default, a CloudTrail trail with an S3 bucket. Deploy it with an administrator of the account.

## What the deployed pieces can do

| Who | Permissions |
|---|---|
| Lambda role | `logs:CreateLogStream`, `logs:PutLogEvents` on its own log group; `sns:Publish` on the alerts topic; `iam:ListUserTags` on users under the canary path |
| Forwarder role (one per extra region) | `events:PutEvents` on the default event bus of the home region |
| EventBridge | `lambda:InvokeFunction` on the alert function, only from the canary rule |
| CloudTrail | write log files to its bucket, only for this account and this trail (`aws:SourceArn`) |
| Canary users | nothing: an inline policy denies every action |
