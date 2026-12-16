variable "name_prefix" {
  type = string
}

variable "kubernetes_version" {
  type    = string
  default = "1.31"
}

variable "subnet_ids" {
  type = list(string)
}

variable "kms_key_arn" {
  description = "Key for envelope encryption of Kubernetes secrets."
  type        = string
}

variable "node_instance_types" {
  type    = list(string)
  default = ["m6i.large"]
}

variable "tags" {
  type    = map(string)
  default = {}
}
