output "topic_arn" {
  description = "SNS topic of the alerts"
  value       = module.alerts.topic_arn
}

output "function_name" {
  description = "Alert Lambda"
  value       = module.alerts.function_name
}

output "trail_name" {
  description = "CloudTrail trail created for the alerts (empty if create_trail is false)"
  value       = module.alerts.trail_name
}
