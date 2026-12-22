variable "name_prefix" {
  description = "Prefix for every resource name"
  type        = string
  default     = "canarykeys"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,30}$", var.name_prefix))
    error_message = "Use 2-31 lowercase letters, digits or dashes (it ends up in an S3 bucket name)."
  }
}

variable "canary_path" {
  description = "IAM path of the canary users. Every user under it raises an alert: keep real users out."
  type        = string
  default     = "/automation/"

  validation {
    condition     = can(regex("^/([A-Za-z0-9+=,.@_-]+/)+$", var.canary_path))
    error_message = "The path must start and end with / and must not be just / (where real users live)."
  }
}

variable "alert_email" {
  description = "Email address for the alerts (AWS sends a confirmation link first). Empty: no subscription."
  type        = string
  default     = ""
}

variable "lambda_zip" {
  description = "Path of the alert Lambda zip, built with: python -m canarykeys build-lambda"
  type        = string
}

variable "lambda_reserved_concurrency" {
  description = "Concurrency reserved for the Lambda (-1: none). New accounts with a limit of 10 cannot reserve any."
  type        = number
  default     = -1
}

variable "create_trail" {
  description = "Create a multi-region CloudTrail trail. Set false if the account already has an active one."
  type        = bool
  default     = true
}

variable "trail_retention_days" {
  description = "Days to keep CloudTrail log files in S3"
  type        = number
  default     = 90
}

variable "log_retention_days" {
  description = "Days to keep the Lambda's logs"
  type        = number
  default     = 90
}

variable "force_destroy" {
  description = "Allow destroying the trail bucket even if it holds logs (labs only)"
  type        = bool
  default     = false
}

variable "tags" {
  description = "Tags added to every resource"
  type        = map(string)
  default     = {}
}
