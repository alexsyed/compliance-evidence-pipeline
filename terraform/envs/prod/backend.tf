# State lives in a versioned, encrypted bucket with S3-native locking (Terraform >= 1.10).
# Bucket, key and region are supplied at init: terraform init -backend-config=prod.s3.tfbackend
terraform {
  backend "s3" {
    encrypt      = true
    use_lockfile = true
  }
}
