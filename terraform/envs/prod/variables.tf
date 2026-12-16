variable "region" {
  type    = string
  default = "us-east-1"
}

variable "name_prefix" {
  type    = string
  default = "payments-prod"
}

variable "azs" {
  type    = list(string)
  default = ["us-east-1a", "us-east-1b", "us-east-1c"]
}

variable "data_classification" {
  description = "Highest data class in this environment: drives which frameworks the evidence report scopes to."
  type        = string
  default     = "pci-cde"

  validation {
    condition     = contains(["pci-cde", "phi", "internal"], var.data_classification)
    error_message = "data_classification must be pci-cde, phi or internal."
  }
}
