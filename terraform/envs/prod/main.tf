module "kms" {
  source      = "../../modules/kms"
  name_prefix = var.name_prefix
  keys = {
    logs = { description = "Audit trail and flow logs", service_principals = ["cloudtrail.amazonaws.com", "delivery.logs.amazonaws.com"] }
    data = { description = "Database storage and snapshots", service_principals = ["rds.amazonaws.com"] }
    eks  = { description = "Kubernetes secrets envelope encryption", service_principals = [] }
  }
}

module "audit" {
  source         = "../../modules/audit-logging"
  name_prefix    = var.name_prefix
  kms_key_arn    = module.kms.key_arns["logs"]
  retention_days = 365
}

module "network" {
  source              = "../../modules/network"
  name_prefix         = var.name_prefix
  azs                 = var.azs
  flow_log_bucket_arn = module.audit.bucket_arn
}

module "data" {
  source                     = "../../modules/data-store"
  name_prefix                = var.name_prefix
  vpc_id                     = module.network.vpc_id
  subnet_ids                 = module.network.private_subnet_ids
  allowed_security_group_ids = [module.network.app_security_group_id]
  kms_key_arn                = module.kms.key_arns["data"]
  backup_retention_days      = 35
}

module "eks" {
  source      = "../../modules/eks"
  name_prefix = var.name_prefix
  subnet_ids  = module.network.private_subnet_ids
  kms_key_arn = module.kms.key_arns["eks"]
}
