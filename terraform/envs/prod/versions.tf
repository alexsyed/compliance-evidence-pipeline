terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      environment         = "prod"
      data_classification = var.data_classification
      managed_by          = "terraform"
      repository          = "compliance-evidence-pipeline"
    }
  }
}
