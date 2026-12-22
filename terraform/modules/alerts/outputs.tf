output "topic_arn" {
  description = "SNS topic of the alerts (add more subscriptions here: SMS, chat webhooks...)"
  value       = aws_sns_topic.alerts.arn
}

output "function_name" {
  description = "Name of the alert Lambda"
  value       = aws_lambda_function.alert.function_name
}

output "rule_arn" {
  description = "EventBridge rule that matches the canary users"
  value       = aws_cloudwatch_event_rule.canary_used.arn
}

output "event_bus_arn" {
  description = "Default event bus of this region, where the forwarders send events from other regions"
  value       = "arn:${local.partition}:events:${local.region}:${local.account_id}:event-bus/default"
}

output "event_pattern" {
  description = "The event pattern, reused by the forwarders"
  value       = local.event_pattern
}

output "trail_name" {
  description = "Name of the CloudTrail trail created by the module (empty if create_trail is false)"
  value       = var.create_trail ? aws_cloudtrail.this[0].name : ""
}
