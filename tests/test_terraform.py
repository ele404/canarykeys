"""Controlli di coerenza tra Terraform e Python.

Non sostituiscono terraform validate (che gira a parte): verificano che le due meta' del
progetto dicano la stessa cosa, perche' un percorso o un nome di handler diverso non da'
errori, semplicemente gli allarmi non arrivano piu'.
"""

import re
import unittest
from pathlib import Path

from canarykeys import alert
from canarykeys.cli import build_parser

ROOT = Path(__file__).resolve().parent.parent / "terraform"
ALERTS = (ROOT / "modules" / "alerts" / "main.tf").read_text(encoding="utf-8")
FORWARDER = (ROOT / "modules" / "forwarder" / "main.tf").read_text(encoding="utf-8")


def default_of(path, variable):
    text = path.read_text(encoding="utf-8")
    block = re.search(r'variable "%s" \{(.*?)\n\}' % variable, text, re.S).group(1)
    return re.search(r'default\s*=\s*"([^"]*)"', block).group(1)


def resource(text, kind, name):
    return re.search(r'resource "%s" "%s" \{(.*?)\n\}' % (kind, name), text, re.S).group(1)


class TerraformMatchesPython(unittest.TestCase):
    def test_same_default_path_everywhere(self):
        cli_default = build_parser().parse_args(["list"]).path
        self.assertEqual(default_of(ROOT / "modules" / "alerts" / "variables.tf", "canary_path"), cli_default)
        self.assertEqual(default_of(ROOT / "examples" / "complete" / "variables.tf", "canary_path"), cli_default)

    def test_rules_see_read_only_calls(self):
        # senza questo stato sts:GetCallerIdentity non arriva a EventBridge
        for text, name in ((ALERTS, "canary_used"), (FORWARDER, "forward")):
            rule = resource(text, "aws_cloudwatch_event_rule", name)
            self.assertIn('state         = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"', rule)

    def test_pattern_matches_users_under_the_path(self):
        self.assertIn('canary_arn_prefix = "arn:${local.partition}:iam::${local.account_id}:user${var.canary_path}"',
                      ALERTS)
        self.assertIn('arn = [{ prefix = local.canary_arn_prefix }]', ALERTS)
        self.assertIn('"AWS API Call via CloudTrail"', ALERTS)
        self.assertIn('"AWS Console Sign In via CloudTrail"', ALERTS)
        # l'inoltro usa lo stesso pattern, non una copia che puo' divergere
        self.assertIn("event_pattern = var.event_pattern", resource(FORWARDER, "aws_cloudwatch_event_rule", "forward"))

    def test_lambda_handler_and_tag_permission(self):
        function = resource(ALERTS, "aws_lambda_function", "alert")
        self.assertIn('handler                        = "alert.handler"', function)
        self.assertTrue(callable(alert.handler))
        self.assertIn('actions = ["iam:ListUserTags"]', ALERTS)
        self.assertIn('resources = ["${local.canary_arn_prefix}*"]', ALERTS)

    def test_path_validation_is_the_same_as_the_cli(self):
        # stessa regola in Terraform e in Python: "/" (dove stanno gli utenti veri) non passa
        text = (ROOT / "modules" / "alerts" / "variables.tf").read_text(encoding="utf-8")
        block = re.search(r'variable "canary_path" \{(.*?)\n\}', text, re.S).group(1)
        terraform_regex = re.search(r'regex\("([^"]+)", var\.canary_path\)', block).group(1)
        manage_source = (ROOT.parent / "canarykeys" / "manage.py").read_text(encoding="utf-8")
        self.assertIn(f'PATH = re.compile(r"{terraform_regex}")', manage_source)
        self.assertIsNone(re.match(terraform_regex, "/"))
        self.assertIsNotNone(re.match(terraform_regex, "/automation/"))

if __name__ == "__main__":
    unittest.main()
