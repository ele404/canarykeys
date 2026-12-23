import configparser
import io
import json
import os
import stat
import tempfile
import unittest
import zipfile
from unittest import mock

from canarykeys.cli import build_lambda, main, write_secret_file
from canarykeys.decoys import render

try:
    import boto3
    from botocore.exceptions import ClientError
    from moto import mock_aws

    from canarykeys import manage
except ImportError:                                  # pragma: no cover
    mock_aws = None


class DecoyTests(unittest.TestCase):
    def test_credentials_file_is_valid_ini(self):
        text = render("credentials", "AKIAEXAMPLEKEY00001", "secret/value+1", "eu-central-1", "prod")
        parser = configparser.ConfigParser()
        parser.read_string(text)
        self.assertEqual(parser["prod"]["aws_access_key_id"], "AKIAEXAMPLEKEY00001")
        self.assertEqual(parser["prod"]["aws_secret_access_key"], "secret/value+1")
        self.assertEqual(parser["prod"]["region"], "eu-central-1")

    def test_env_and_json(self):
        env = dict(line.split("=", 1) for line in render("env", "AKIAX", "s=1").splitlines())
        self.assertEqual(env, {"AWS_ACCESS_KEY_ID": "AKIAX", "AWS_SECRET_ACCESS_KEY": "s=1",
                               "AWS_DEFAULT_REGION": "us-east-1"})
        self.assertEqual(json.loads(render("json", "AKIAX", "s"))["aws_access_key_id"], "AKIAX")

    def test_secret_file_is_private_and_not_overwritten_by_default(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "credentials")
            write_secret_file(path, "first", force=False)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                write_secret_file(path, "second", force=False)
            # sovrascrivendo un file leggibile da tutti, i permessi diventano comunque 600
            os.chmod(path, 0o644)
            write_secret_file(path, "third", force=True)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            with open(path) as handle:
                self.assertEqual(handle.read(), "third")

    def test_unknown_format(self):
        with self.assertRaises(ValueError):
            render("yaml", "a", "b")


class LambdaZipTests(unittest.TestCase):
    def test_zip_contains_only_alert_and_is_reproducible(self):
        with tempfile.TemporaryDirectory() as folder:
            a, b = os.path.join(folder, "a.zip"), os.path.join(folder, "b.zip")
            build_lambda(a)
            build_lambda(b)
            with open(a, "rb") as fa, open(b, "rb") as fb:
                self.assertEqual(fa.read(), fb.read())
            with zipfile.ZipFile(a) as archive:
                self.assertEqual(archive.namelist(), ["alert.py"])
                self.assertIn(b"def handler(event, context)", archive.read("alert.py"))

    def test_cli_build_lambda(self):
        with tempfile.TemporaryDirectory() as folder:
            out = io.StringIO()
            code = main(["build-lambda", "-o", os.path.join(folder, "l.zip")], out=out, err=io.StringIO())
            self.assertEqual(code, 0)
            self.assertIn("handler alert.handler", out.getvalue())
            self.assertEqual(main(["build-lambda", "-o", os.path.join(folder, "no", "l.zip")],
                                  out=io.StringIO(), err=io.StringIO()), 2)


@unittest.skipIf(mock_aws is None, "moto is not installed")
class ManageTests(unittest.TestCase):
    def setUp(self):
        env = {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": "us-east-1"}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.mock = mock_aws()
        self.mock.start()
        self.addCleanup(self.mock.stop)
        self.iam = boto3.client("iam")
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name

    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        return main(argv, out=out, err=err, iam=self.iam), out.getvalue(), err.getvalue()

    def test_create_builds_a_harmless_tagged_user(self):
        key_id, secret, arn = manage.create(self.iam, "jenkins-backup", "jenkins01: ~/.aws/credentials")
        self.assertTrue(arn.endswith(":user/automation/jenkins-backup"))
        self.assertTrue(key_id and secret)
        user = self.iam.get_user(UserName="jenkins-backup")["User"]
        self.assertEqual(user["Path"], "/automation/")
        tags = {t["Key"]: t["Value"] for t in self.iam.list_user_tags(UserName="jenkins-backup")["Tags"]}
        self.assertEqual(tags["canarykeys:planted-in"], "jenkins01: ~/.aws/credentials")
        self.assertEqual(tags["canarykeys:canary"], "true")
        policy = self.iam.get_user_policy(UserName="jenkins-backup", PolicyName="canary-deny-all")["PolicyDocument"]
        self.assertEqual(policy["Statement"][0]["Effect"], "Deny")
        self.assertEqual(policy["Statement"][0]["Action"], "*")
        self.assertEqual(self.iam.list_attached_user_policies(UserName="jenkins-backup")["AttachedPolicies"], [])

    def test_warns_when_the_decoy_lands_in_a_git_checkout(self):
        inside = os.path.join(self.tmp, "repo", "sub")
        os.makedirs(inside)
        os.mkdir(os.path.join(self.tmp, "repo", ".git"))
        code, _out, err = self.run_main(["create", "one", "--planted-in", "x", "--out", os.path.join(inside, "d")])
        self.assertEqual(code, 0)
        self.assertIn("inside the Git repository", err)
        code, _out, err = self.run_main(["create", "two", "--planted-in", "x", "--out", os.path.join(self.tmp, "d")])
        self.assertEqual(code, 0)
        self.assertNotIn("Git repository", err)

    def test_create_validation(self):
        for name, path, planted in [("bad name", "/automation/", "x"), ("ok", "/", "x"),
                                    ("ok", "automation", "x"), ("ok", "/automation/", "  ")]:
            with self.subTest(name=name, path=path, planted=planted):
                with self.assertRaises(manage.CanaryError):
                    manage.create(self.iam, name, planted, path)
        manage.create(self.iam, "dup", "x")
        with self.assertRaises(manage.CanaryError) as ctx:
            manage.create(self.iam, "dup", "x")
        self.assertIn("already exists", str(ctx.exception))

    def test_failed_key_creation_leaves_nothing_behind(self):
        error = ClientError({"Error": {"Code": "LimitExceeded", "Message": "x"}}, "CreateAccessKey")
        with mock.patch.object(self.iam, "create_access_key", side_effect=error):
            with self.assertRaises(manage.CanaryError):
                manage.create(self.iam, "half", "x")
        users = [u["UserName"] for u in self.iam.list_users()["Users"]]
        self.assertNotIn("half", users)

    def test_list_check_delete_through_cli(self):
        path = os.path.join(self.tmp, "credentials")
        code, out, _ = self.run_main(["create", "ci-deploy", "--planted-in", "gitlab runner", "--out", path,
                                      "--file-region", "eu-central-1"])
        self.assertEqual(code, 0)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        parser = configparser.ConfigParser()
        parser.read(path)
        self.assertTrue(parser["default"]["aws_access_key_id"])
        self.assertEqual(parser["default"]["region"], "eu-central-1")

        code, out, _ = self.run_main(["list"])
        self.assertIn("ci-deploy", out)
        self.assertIn("gitlab runner", out)

        code, out, _ = self.run_main(["check"])
        self.assertEqual(code, 0)
        self.assertIn("No canary key has been used", out)

        used = [("AKIAEXAMPLE", "Active", "2026-12-19 10:15:00+00:00", "sts", "us-east-1")]
        with mock.patch.object(manage, "usage", return_value=used):
            code, out, _ = self.run_main(["check"])
        self.assertEqual(code, 1)
        self.assertIn("USED     ci-deploy", out)
        self.assertIn("Planted in: gitlab runner", out)

        code, out, _ = self.run_main(["delete", "ci-deploy"])
        self.assertEqual(code, 0)
        self.assertNotIn("ci-deploy", [u["UserName"] for u in self.iam.list_users()["Users"]])

    def test_create_does_not_overwrite(self):
        path = os.path.join(self.tmp, ".env")
        with open(path, "w") as handle:
            handle.write("REAL=1\n")
        code, _, err = self.run_main(["create", "app", "--planted-in", "x", "--out", path, "--format", "env"])
        self.assertEqual(code, 2)
        self.assertIn("exists (use --force to overwrite)", err)
        self.assertNotIn("app", [u["UserName"] for u in self.iam.list_users()["Users"]])
        code, _, _ = self.run_main(["create", "app", "--planted-in", "x", "--out", path, "--format", "env", "--force"])
        self.assertEqual(code, 0)
        with open(path) as handle:
            self.assertIn("AWS_ACCESS_KEY_ID=", handle.read())

    def test_unwritable_out_removes_the_canary(self):
        missing_dir = os.path.join(self.tmp, "no", "f")
        code, _, err = self.run_main(["create", "lost", "--planted-in", "x", "--out", missing_dir])
        self.assertEqual(code, 2)
        self.assertIn("removed", err)
        self.assertNotIn("lost", [u["UserName"] for u in self.iam.list_users()["Users"]])

    def test_create_to_stdout(self):
        code, out, err = self.run_main(["create", "printed", "--planted-in", "x", "--format", "json"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["aws_secret_access_key"])
        self.assertIn("shown only once", err)

    def test_delete_refuses_real_users(self):
        self.iam.create_user(UserName="alice", Path="/automation/")         # nel percorso ma senza tag
        self.iam.create_user(UserName="bob")                                # fuori dal percorso
        for name in ("alice", "bob"):
            code, _, err = self.run_main(["delete", name])
            self.assertEqual(code, 2)
            self.assertIn("refusing", err)
        # anche con il tag giusto, fuori dal percorso non si cancella
        self.iam.create_user(UserName="carol", Path="/", Tags=[{"Key": "canarykeys:canary", "Value": "true"}])
        code, _, err = self.run_main(["delete", "carol"])
        self.assertEqual(code, 2)
        self.assertIn("refusing", err)
        self.assertIn("carol", [u["UserName"] for u in self.iam.list_users()["Users"]])
        code, _, err = self.run_main(["delete", "ghost"])
        self.assertEqual(code, 2)

    def test_delete_detaches_managed_policies(self):
        # come quando AWS mette in quarantena una chiave trovata su GitHub pubblico
        manage.create(self.iam, "leaked", "x")
        policy = self.iam.create_policy(PolicyName="Quarantine", PolicyDocument=json.dumps(manage.DENY_ALL))
        arn = policy["Policy"]["Arn"]
        self.iam.attach_user_policy(UserName="leaked", PolicyArn=arn)
        code, _, err = self.run_main(["delete", "leaked"])
        self.assertEqual(code, 0, err)
        self.assertNotIn("leaked", [u["UserName"] for u in self.iam.list_users()["Users"]])

    def test_delete_conflict_explains_what_to_do(self):
        # AWS rifiuta di cancellare un utente ancora in un gruppo; moto no, quindi simulo la risposta
        manage.create(self.iam, "grouped", "x")
        error = ClientError({"Error": {"Code": "DeleteConflict", "Message": "x"}}, "DeleteUser")
        with mock.patch.object(self.iam, "delete_user", side_effect=error):
            code, _, err = self.run_main(["delete", "grouped"])
        self.assertEqual(code, 2)
        self.assertIn("still attached", err)

    def test_list_flags_untagged_users_in_path(self):
        self.iam.create_user(UserName="alice", Path="/automation/")
        _, out, _ = self.run_main(["list"])
        self.assertIn("[no canarykeys tag: a real user?]", out)

    def test_aws_errors_exit_2(self):
        error = ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, "ListUsers")
        with mock.patch.object(manage, "canaries", side_effect=error):
            code, _, err = self.run_main(["list"])
        self.assertEqual(code, 2)
        self.assertIn("AccessDenied", err)

    def test_unknown_profile(self):
        err = io.StringIO()
        code = main(["list", "--profile", "does-not-exist-canarykeys"], out=io.StringIO(), err=err)
        self.assertEqual(code, 2)
        self.assertIn("cannot talk to AWS", err.getvalue())


if __name__ == "__main__":
    unittest.main()
