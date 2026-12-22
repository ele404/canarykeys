import contextlib
import io
import json
import os
import unittest
from pathlib import Path
from unittest import mock

from canarykeys import alert
from tests.events import CANARY_ARN, denied_list_buckets, get_caller_identity

try:
    import boto3
    from moto import mock_aws
except ImportError:                                  # pragma: no cover
    mock_aws = None

TAGS = {"canarykeys:planted-in": "jenkins01: /var/lib/jenkins/.aws/credentials"}


class BuildAlertTests(unittest.TestCase):
    def test_get_caller_identity(self):
        subject, message = alert.build_alert(get_caller_identity(), TAGS)
        self.assertEqual(subject, "Canary key used: jenkins-backup (sts:GetCallerIdentity)")
        self.assertIn("Planted in:  jenkins01: /var/lib/jenkins/.aws/credentials", message)
        self.assertIn("Call:        sts:GetCallerIdentity in us-east-1, allowed", message)
        self.assertIn("From:        203.0.113.45", message)
        self.assertIn("User agent:  TruffleHog", message)
        self.assertIn("Access key:  AKIAIOSFODNN7EXAMPLE", message)
        self.assertIn(CANARY_ARN, message)

    def test_denied_call_in_other_region(self):
        _, message = alert.build_alert(denied_list_buckets(), TAGS)
        self.assertIn("s3:ListBuckets in eu-central-1, denied (AccessDenied)", message)

    def test_console_sign_in(self):
        event = get_caller_identity()
        event["detail-type"] = "AWS Console Sign In via CloudTrail"
        event["detail"]["eventName"] = "ConsoleLogin"
        _, message = alert.build_alert(event, TAGS)
        self.assertIn("Call:        console sign-in", message)

    def test_missing_tag_and_fields(self):
        subject, message = alert.build_alert({"detail": {}}, {})
        self.assertIn("(no canarykeys:planted-in tag on the user)", message)
        self.assertTrue(subject.startswith("Canary key used:"))
        alert.build_alert({}, None)

    def test_attacker_text_is_cleaned_and_limited(self):
        event = get_caller_identity()
        event["detail"]["userAgent"] = "evil\x1b[2J\r\nSubject: fake" + "x" * 1000
        _, message = alert.build_alert(event, TAGS)
        ua_line = [line for line in message.splitlines() if line.startswith("User agent:")][0]
        self.assertNotIn("\x1b", message)
        self.assertNotIn("\r", message)
        self.assertLessEqual(len(ua_line), len("User agent:  ") + alert.TRUNCATE)
        self.assertNotIn("\nSubject: fake", message)

    def test_subject_fits_sns_limit(self):
        event = get_caller_identity()
        event["detail"]["userIdentity"]["arn"] = "arn:aws:iam::123456789012:user/automation/" + "n" * 64
        event["detail"]["eventName"] = "X" * 200
        subject, _ = alert.build_alert(event, TAGS)
        self.assertLessEqual(len(subject), 100)


@unittest.skipIf(mock_aws is None, "moto is not installed")
class HandlerTests(unittest.TestCase):
    def setUp(self):
        env = {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": "us-east-1"}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        alert._clients.clear()
        self.addCleanup(alert._clients.clear)

    def published(self, topic_arn):
        from moto.sns.models import sns_backends
        topic = sns_backends["123456789012"]["us-east-1"].topics[topic_arn]
        return topic.sent_notifications

    def test_handler_reads_tags_and_publishes(self):
        with mock_aws():
            iam, sns = boto3.client("iam"), boto3.client("sns")
            iam.create_user(UserName="jenkins-backup", Path="/automation/",
                            Tags=[{"Key": k, "Value": v} for k, v in TAGS.items()])
            topic = sns.create_topic(Name="canary-alerts")["TopicArn"]
            with mock.patch.dict(os.environ, {"TOPIC_ARN": topic}), contextlib.redirect_stdout(io.StringIO()) as log:
                result = alert.handler(get_caller_identity(), None)
            sent = self.published(topic)
        self.assertTrue(result["alerted"])
        self.assertIn('"alert": "Canary key used: jenkins-backup', log.getvalue())   # riga nei log
        self.assertEqual(len(sent), 1)
        _id, message, subject = sent[0][:3]
        self.assertIn("jenkins01: /var/lib/jenkins/.aws/credentials", message)
        self.assertEqual(subject, "Canary key used: jenkins-backup (sts:GetCallerIdentity)")

    def test_alert_is_sent_even_if_tags_cannot_be_read(self):
        with mock_aws():
            topic = boto3.client("sns").create_topic(Name="canary-alerts")["TopicArn"]
            with mock.patch.dict(os.environ, {"TOPIC_ARN": topic}), contextlib.redirect_stdout(io.StringIO()) as log:
                alert.handler(get_caller_identity(), None)        # l'utente non esiste nel mock
            sent = self.published(topic)
        self.assertEqual(len(sent), 1)
        self.assertIn("no canarykeys:planted-in tag", sent[0][1])
        self.assertIn("cannot read tags", log.getvalue())


class LambdaPackagingTests(unittest.TestCase):
    def test_alert_module_has_no_package_imports(self):
        # nello zip c'e' solo alert.py: non puo' importare altri moduli del pacchetto
        source = Path(alert.__file__).read_text(encoding="utf-8")
        self.assertNotIn("from .", source)
        self.assertNotIn("import canarykeys", source)
        json.loads(json.dumps(get_caller_identity()))


if __name__ == "__main__":
    unittest.main()
