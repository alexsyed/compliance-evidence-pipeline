variable "name_prefix" {
  type = string
}

variable "kms_key_arn" {
  description = "Customer-managed key for trail and log bucket encryption."
  type        = string
}

variable "retention_days" {
  description = "Object Lock retention for audit logs. PCI DSS asks for 12 months of history."
  type        = number
  default     = 365

  validation {
    condition     = var.retention_days >= 365
    error_message = "Audit log retention must be at least 365 days."
  }
}

variable "tags" {
  type    = map(string)
  default = {}
}
