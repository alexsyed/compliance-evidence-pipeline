variable "name_prefix" {
  type = string
}

variable "keys" {
  description = "Customer-managed keys to create, keyed by purpose (logs, data, eks). Each lists the AWS service principals allowed to use it."
  type = map(object({
    description        = string
    service_principals = list(string)
  }))
}

variable "tags" {
  type    = map(string)
  default = {}
}
