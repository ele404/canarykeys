output "rule_arn" {
  description = "EventBridge rule that forwards canary events from this region"
  value       = aws_cloudwatch_event_rule.forward.arn
}
