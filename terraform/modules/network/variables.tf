variable "name_prefix" {
  type = string
}

variable "cidr" {
  type    = string
  default = "10.40.0.0/16"
}

variable "azs" {
  type = list(string)
}

variable "flow_log_bucket_arn" {
  description = "Destination for VPC flow logs (the audit bucket)."
  type        = string
}

variable "tags" {
  type    = map(string)
  default = {}
}
