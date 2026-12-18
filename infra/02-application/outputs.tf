output "app_url" {
  description = "Public URL of the Email Phishing Detector via Application Load Balancer."
  value       = "http://${aws_lb.app.dns_name}"
}

output "health_url" {
  description = "Health check endpoint via ALB."
  value       = "http://${aws_lb.app.dns_name}/health"
}

output "alb_dns_name" {
  value = aws_lb.app.dns_name
}

output "autoscaling_group_name" {
  value = aws_autoscaling_group.app.name
}

output "elasticache_endpoint" {
  description = "ElastiCache Redis endpoint (empty if disabled)."
  value       = var.enable_elasticache ? aws_elasticache_cluster.redis[0].cache_nodes[0].address : "disabled"
}

output "cloudwatch_dashboard_url" {
  description = "Direct link to the CloudWatch Observability Dashboard in the AWS Console."
  value       = "https://${local.aws_region}.console.aws.amazon.com/cloudwatch/home?region=${local.aws_region}#dashboards:name=${aws_cloudwatch_dashboard.main.dashboard_name}"
}

output "cloudwatch_log_group_app" {
  description = "CloudWatch Log Group where structured JSON application logs are streamed."
  value       = aws_cloudwatch_log_group.app.name
}

output "cloudwatch_log_group_bootstrap" {
  description = "CloudWatch Log Group for EC2 user_data bootstrap troubleshooting."
  value       = aws_cloudwatch_log_group.bootstrap.name
}
