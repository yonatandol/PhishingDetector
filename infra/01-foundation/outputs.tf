output "aws_region" {
  description = "AWS region where foundation resources are deployed."
  value       = var.aws_region
}

output "project_name" {
  value = var.project_name
}

output "environment" {
  value = var.environment
}

output "app_port" {
  value = var.app_port
}

output "vpc_id" {
  value = aws_vpc.main.id
}

output "public_subnet_ids" {
  value = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  value = aws_subnet.private[*].id
}

output "alb_security_group_id" {
  value = aws_security_group.alb.id
}

output "app_security_group_id" {
  value = aws_security_group.app.id
}

output "rds_security_group_id" {
  value = aws_security_group.rds.id
}

output "redis_security_group_id" {
  value = aws_security_group.redis.id
}

output "db_instance_id" {
  value = aws_db_instance.postgres.identifier
}

output "db_endpoint" {
  value = aws_db_instance.postgres.address
}

output "db_port" {
  value = aws_db_instance.postgres.port
}

output "db_name" {
  value = aws_db_instance.postgres.db_name
}

output "db_secret_arn" {
  description = "Secrets Manager ARN storing the RDS PostgreSQL credentials."
  value       = aws_secretsmanager_secret.db_credentials.arn
}
