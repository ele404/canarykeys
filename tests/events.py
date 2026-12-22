"""Eventi EventBridge come quelli che arrivano alla Lambda, con dentro l'evento CloudTrail.
Valori d'esempio: account 123456789012, IP di documentazione (RFC 5737)."""

import copy

CANARY_ARN = "arn:aws:iam::123456789012:user/automation/jenkins-backup"

GET_CALLER_IDENTITY = {
    "version": "0",
    "id": "6a7e8feb-b491-4cf7-a9f1-bf3703467718",
    "detail-type": "AWS API Call via CloudTrail",
    "source": "aws.sts",
    "account": "123456789012",
    "time": "2026-12-19T10:15:02Z",
    "region": "us-east-1",
    "resources": [],
    "detail": {
        "eventVersion": "1.08",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDAEXAMPLEUSERID",
            "arn": CANARY_ARN,
            "accountId": "123456789012",
            "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
            "userName": "jenkins-backup",
        },
        "eventTime": "2026-12-19T10:14:58Z",
        "eventSource": "sts.amazonaws.com",
        "eventName": "GetCallerIdentity",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.45",
        "userAgent": "TruffleHog",
        "requestParameters": None,
        "responseElements": None,
        "eventID": "1b5b7a6c-3c3f-4e0a-9d63-5f4e2a0d8c11",
        "readOnly": True,
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": "123456789012",
    },
}


def denied_list_buckets():
    event = copy.deepcopy(GET_CALLER_IDENTITY)
    event["source"] = "aws.s3"
    event["region"] = "eu-central-1"
    event["detail"].update({"eventSource": "s3.amazonaws.com", "eventName": "ListBuckets",
                            "awsRegion": "eu-central-1", "errorCode": "AccessDenied",
                            "errorMessage": "User is not authorized to perform: s3:ListAllMyBuckets",
                            "userAgent": "aws-cli/2.17.0 Python/3.12.6 Linux/6.8.0"})
    return event


def get_caller_identity():
    return copy.deepcopy(GET_CALLER_IDENTITY)
