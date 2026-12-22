variable "home_region" {
  description = "Region of the Lambda, the SNS topic and the trail"
  type        = string
  default     = "eu-central-1"
}

variable "name_prefix" {
  description = "Prefix for resource names"
  type        = string
  default     = "canarykeys"
}

variable "canary_path" {
  description = "IAM path of the canary users (the same --path used with the CLI)"
  type        = string
  default     = "/automation/"
}

variable "alert_email" {
  description = "Where the alerts go"
  type        = string
}

variable "lambda_zip" {
  description = "Zip built with: python -m canarykeys build-lambda -o terraform/examples/complete/lambda.zip"
  type        = string
  default     = "lambda.zip"
}

variable "create_trail" {
  description = "false if the account already has an active CloudTrail trail"
  type        = bool
  default     = true
}

variable "force_destroy" {
  description = "Allow terraform destroy to delete the trail bucket with its logs (labs only)"
  type        = bool
  default     = false
}
