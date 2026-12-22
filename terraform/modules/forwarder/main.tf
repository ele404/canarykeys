# modules/forwarder - inoltra gli eventi degli utenti esca da un'altra regione a quella
# dove c'e' la Lambda.
#
# CloudTrail consegna l'evento di una chiamata a EventBridge nella regione dove la chiamata
# e' stata fatta. Chi prova una chiave rubata spesso usa us-east-1 (l'endpoint globale di
# STS e' li'), ma puo' scegliere qualsiasi regione: una regola per regione, che inoltra al
# bus della regione principale, copre quelle che elenchi.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

data "aws_region" "current" {}

locals {
  tags = merge(var.tags, { Module = "canarykeys-forwarder" })
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

# I ruoli IAM sono globali: il nome contiene la regione per non scontrarsi tra forwarder.
resource "aws_iam_role" "forward" {
  name               = "${var.name_prefix}-forward-${data.aws_region.current.name}"
  assume_role_policy = data.aws_iam_policy_document.trust.json
  tags               = local.tags
}

data "aws_iam_policy_document" "forward" {
  statement {
    actions   = ["events:PutEvents"]
    resources = [var.home_bus_arn]
  }
}

resource "aws_iam_role_policy" "forward" {
  name   = "forward-to-home-bus"
  role   = aws_iam_role.forward.id
  policy = data.aws_iam_policy_document.forward.json
}

resource "aws_cloudwatch_event_rule" "forward" {
  name          = "${var.name_prefix}-used-forward"
  description   = "Forwards canary events from this region to ${var.home_bus_arn}"
  state         = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
  event_pattern = var.event_pattern
  tags          = local.tags
}

resource "aws_cloudwatch_event_target" "home_bus" {
  rule     = aws_cloudwatch_event_rule.forward.name
  arn      = var.home_bus_arn
  role_arn = aws_iam_role.forward.arn
}
