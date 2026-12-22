variable "home_bus_arn" {
  description = "ARN of the default event bus in the region of the alerts module (its event_bus_arn output)"
  type        = string
}

variable "event_pattern" {
  description = "Event pattern of the alerts module (its event_pattern output)"
  type        = string
}

variable "name_prefix" {
  description = "Prefix for resource names, the same as the alerts module"
  type        = string
  default     = "canarykeys"
}

variable "tags" {
  description = "Tags added to every resource"
  type        = map(string)
  default     = {}
}
