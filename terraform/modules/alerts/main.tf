# modules/alerts - la catena che trasforma l'uso di una chiave esca in un'email.
#
#   chiamata con la chiave esca -> CloudTrail -> EventBridge (regola sul percorso IAM
#   degli utenti esca) -> Lambda (legge dove era la chiave, compone il messaggio) -> SNS -> email
#
# EventBridge riceve gli eventi delle chiamate API solo se nell'account c'e' un trail
# CloudTrail attivo: questo modulo ne crea uno (create_trail), oppure usa quello che c'e'.
# La regola e' nello stato ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS: senza, gli eventi
# in sola lettura (Get*, List*, Describe*) non arrivano, e sts:GetCallerIdentity, la prima
# cosa che fa chi prova una chiave rubata, passerebbe inosservata.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.name
  tags       = merge(var.tags, { Module = "canarykeys-alerts" })

  # tutti gli utenti nel percorso degli esca, qualsiasi chiamata o accesso alla console
  canary_arn_prefix = "arn:${local.partition}:iam::${local.account_id}:user${var.canary_path}"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"]
    detail = {
      userIdentity = {
        arn = [{ prefix = local.canary_arn_prefix }]
      }
    }
  })
  trail_name = "${var.name_prefix}-trail"
}

# ---------------------------------------------------------------------------------------
# SNS: dove arrivano gli allarmi
# ---------------------------------------------------------------------------------------

# Chiave gestita da AWS e non una chiave KMS propria: costa zero (una chiave propria ~1 USD/mese).
#tfsec:ignore:aws-sns-topic-encryption-use-cmk
resource "aws_sns_topic" "alerts" {
  name              = "${var.name_prefix}-alerts"
  kms_master_key_id = "alias/aws/sns" # cifrato con la chiave gestita da AWS: niente costi KMS
  tags              = local.tags
}

# L'email va confermata cliccando il link che AWS manda all'indirizzo: finche' non lo fai,
# gli allarmi non arrivano.
resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ---------------------------------------------------------------------------------------
# Lambda che compone l'allarme
# ---------------------------------------------------------------------------------------

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "${var.name_prefix}-alert-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
  tags               = local.tags
}

# Il minimo: scrivere i propri log, pubblicare sul topic, leggere i tag degli utenti esca.
data "aws_iam_policy_document" "lambda" {
  statement {
    sid     = "OwnLogs"
    actions = ["logs:CreateLogStream", "logs:PutLogEvents"]
    # ":*" = gli stream di log di questo solo gruppo: Lambda ne crea uno nuovo a ogni avvio
    #tfsec:ignore:aws-iam-no-policy-wildcards
    resources = ["${aws_cloudwatch_log_group.lambda.arn}:*"]
  }
  statement {
    sid       = "PublishAlerts"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
  statement {
    sid     = "ReadCanaryTags"
    actions = ["iam:ListUserTags"]
    # "*" = gli utenti esca, che si creano dopo con la CLI: solo nel loro percorso, solo lettura
    #tfsec:ignore:aws-iam-no-policy-wildcards
    resources = ["${local.canary_arn_prefix}*"]
  }
}

resource "aws_iam_role_policy" "lambda" {
  name   = "alert"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda.json
}

#tfsec:ignore:aws-cloudwatch-log-group-customer-key
resource "aws_cloudwatch_log_group" "lambda" {
  #checkov:skip=CKV_AWS_158:the logs hold one line per alert, no secrets; a CMK costs about 1 USD a month (README)
  #checkov:skip=CKV_AWS_338:retention is a variable; a lab does not need a year of Lambda logs (README)
  name              = "/aws/lambda/${var.name_prefix}-alert"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

#tfsec:ignore:aws-lambda-enable-tracing
resource "aws_lambda_function" "alert" {
  #checkov:skip=CKV_AWS_50:X-Ray tracing adds cost and nothing useful for a function that sends one message
  #checkov:skip=CKV_AWS_116:EventBridge retries delivery for up to 24 hours; failures also show in the function's log
  #checkov:skip=CKV_AWS_117:the function only calls IAM and SNS public endpoints; a VPC would need NAT or endpoints (cost)
  #checkov:skip=CKV_AWS_272:code signing needs a signing profile; the zip is built from this repository
  #checkov:skip=CKV_AWS_173:the only environment variable is the topic ARN, not a secret
  #checkov:skip=CKV_AWS_115:reserving concurrency fails on new accounts with a limit of 10; see lambda_reserved_concurrency
  function_name                  = "${var.name_prefix}-alert"
  description                    = "Sends an alert when a canary access key is used"
  role                           = aws_iam_role.lambda.arn
  runtime                        = "python3.13"
  handler                        = "alert.handler"
  filename                       = var.lambda_zip
  source_code_hash               = filebase64sha256(var.lambda_zip)
  timeout                        = 15
  memory_size                    = 128
  reserved_concurrent_executions = var.lambda_reserved_concurrency
  tags                           = local.tags

  environment {
    variables = {
      TOPIC_ARN = aws_sns_topic.alerts.arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy.lambda]
}

# ---------------------------------------------------------------------------------------
# EventBridge: la regola sugli utenti esca
# ---------------------------------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "canary_used" {
  name          = "${var.name_prefix}-used"
  description   = "Any API call or console sign-in by a user under ${var.canary_path}"
  state         = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
  event_pattern = local.event_pattern
  tags          = local.tags
}

resource "aws_cloudwatch_event_target" "lambda" {
  rule = aws_cloudwatch_event_rule.canary_used.name
  arn  = aws_lambda_function.alert.arn

  retry_policy {
    maximum_event_age_in_seconds = 86400
    maximum_retry_attempts       = 185
  }
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.alert.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.canary_used.arn
}

# ---------------------------------------------------------------------------------------
# CloudTrail (facoltativo): senza un trail attivo EventBridge non riceve gli eventi
# ---------------------------------------------------------------------------------------

#tfsec:ignore:aws-s3-enable-bucket-logging
#tfsec:ignore:aws-cloudtrail-require-bucket-access-logging
resource "aws_s3_bucket" "trail" {
  #checkov:skip=CKV_AWS_18:access logging needs a second bucket; this one only stores CloudTrail logs (README)
  #checkov:skip=CKV_AWS_144:cross-region replication doubles the cost of a lab trail
  #checkov:skip=CKV2_AWS_62:event notifications are not needed: alerts come from EventBridge
  #checkov:skip=CKV_AWS_145:SSE-S3 instead of a KMS key, to keep the cost at zero (README)
  count         = var.create_trail ? 1 : 0
  bucket        = "${var.name_prefix}-trail-${local.account_id}"
  force_destroy = var.force_destroy
  tags          = local.tags
}

resource "aws_s3_bucket_public_access_block" "trail" {
  count                   = var.create_trail ? 1 : 0
  bucket                  = aws_s3_bucket.trail[0].id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# SSE-S3 e non KMS: costo zero; i log CloudTrail non contengono segreti
#tfsec:ignore:aws-s3-encryption-customer-key
resource "aws_s3_bucket_server_side_encryption_configuration" "trail" {
  count  = var.create_trail ? 1 : 0
  bucket = aws_s3_bucket.trail[0].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "trail" {
  count  = var.create_trail ? 1 : 0
  bucket = aws_s3_bucket.trail[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "trail" {
  count  = var.create_trail ? 1 : 0
  bucket = aws_s3_bucket.trail[0].id
  rule {
    id     = "expire-trail-logs"
    status = "Enabled"
    filter {}
    expiration {
      days = var.trail_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 7
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# La policy che permette a CloudTrail (e solo per questo trail) di scrivere nel bucket,
# e che rifiuta le richieste non cifrate.
data "aws_iam_policy_document" "trail_bucket" {
  count = var.create_trail ? 1 : 0
  statement {
    sid       = "CloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.trail[0].arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:cloudtrail:${local.region}:${local.account_id}:trail/${local.trail_name}"]
    }
  }
  statement {
    sid       = "CloudTrailWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail[0].arn}/AWSLogs/${local.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:cloudtrail:${local.region}:${local.account_id}:trail/${local.trail_name}"]
    }
  }
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.trail[0].arn, "${aws_s3_bucket.trail[0].arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  count  = var.create_trail ? 1 : 0
  bucket = aws_s3_bucket.trail[0].id
  policy = data.aws_iam_policy_document.trail_bucket[0].json
}

#tfsec:ignore:aws-cloudtrail-enable-at-rest-encryption
#tfsec:ignore:aws-cloudtrail-ensure-cloudwatch-integration
resource "aws_cloudtrail" "this" {
  #checkov:skip=CKV_AWS_35:SSE-S3 instead of a KMS key, to keep the cost at zero (README)
  #checkov:skip=CKV_AWS_252:an SNS notification per log file is not needed: alerts come from EventBridge
  #checkov:skip=CKV2_AWS_10:CloudWatch Logs would bill every management event; EventBridge already gets them
  count                         = var.create_trail ? 1 : 0
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.trail[0].id
  is_multi_region_trail         = true # gli eventi di tutte le regioni, cosi' anche i forwarder li ricevono
  include_global_service_events = true
  enable_log_file_validation    = true
  tags                          = local.tags

  depends_on = [aws_s3_bucket_policy.trail]
}
