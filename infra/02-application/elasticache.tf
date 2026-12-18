# Optional AWS ElastiCache (Redis) in Private Subnets (Assignment 2 Bonus)

resource "aws_elasticache_subnet_group" "redis" {
  count       = var.enable_elasticache ? 1 : 0
  name        = "${local.project_name}-redis-subnets"
  description = "Private subnets for Phishing Detector ElastiCache Redis"
  subnet_ids  = data.terraform_remote_state.foundation.outputs.private_subnet_ids
}

resource "aws_elasticache_cluster" "redis" {
  count                = var.enable_elasticache ? 1 : 0
  cluster_id           = "${local.project_name}-redis"
  engine               = "redis"
  engine_version       = "7.1"
  node_type            = var.redis_node_type
  num_cache_nodes      = 1
  parameter_group_name = "default.redis7"
  port                 = 6379

  subnet_group_name  = aws_elasticache_subnet_group.redis[0].name
  security_group_ids = [data.terraform_remote_state.foundation.outputs.redis_security_group_id]

  tags = {
    Name = "${local.project_name}-redis"
  }
}

locals {
  redis_url = var.enable_elasticache ? "redis://${aws_elasticache_cluster.redis[0].cache_nodes[0].address}:6379/0" : ""
}
