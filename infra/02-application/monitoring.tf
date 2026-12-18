# CloudWatch Observability Stack (Assignment 2 — Section 1.1 Monitoring)
#
# Demonstrates all 5 required monitoring capabilities out of the box:
#   1. EC2 / Target health      -> HealthyHostCount, UnHealthyHostCount, StatusCheckFailed
#   2. CPU & system resources   -> CPUUtilization + CloudWatch Agent Memory & Disk %
#   3. ALB request volume       -> RequestCount & TargetResponseTime
#   4. Request success/failure  -> HTTPCode_Target_2XX / 4XX / 5XX & ELB_5XX
#   5. Application logs         -> CloudWatch Logs (/phishing-detector/app) + Logs Insights

# ---------------------------------------------------------------------------
# 1. CloudWatch Log Groups
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "app" {
  name              = "/${local.project_name}/app"
  retention_in_days = 7
}

resource "aws_cloudwatch_log_group" "bootstrap" {
  name              = "/${local.project_name}/bootstrap"
  retention_in_days = 7
}

# Saved Logs Insights query for structured JSON phishing scan & HTTP logs
resource "aws_cloudwatch_query_definition" "recent_app_events" {
  name            = "${local.project_name}-recent-scans-and-requests"
  log_group_names = [aws_cloudwatch_log_group.app.name]

  query_string = <<-EOQ
    fields @timestamp, instance_id, level, message, method, path, status_code, risk_score, risk_level, cache_hit, latency_ms
    | sort @timestamp desc
    | limit 50
  EOQ
}

# ---------------------------------------------------------------------------
# 2. SNS Alert Topic & CloudWatch Alarms
# ---------------------------------------------------------------------------
resource "aws_sns_topic" "alerts" {
  name = "${local.project_name}-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email != "" ? 1 : 0
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_metric_alarm" "unhealthy_hosts" {
  alarm_name          = "${local.project_name}-unhealthy-ec2-targets"
  alarm_description   = "Triggers when one or more EC2 instances fail ALB /health checks."
  namespace           = "AWS/ApplicationELB"
  metric_name         = "UnHealthyHostCount"
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 2
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    TargetGroup  = aws_lb_target_group.app.arn_suffix
    LoadBalancer = aws_lb.app.arn_suffix
  }

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "high_cpu" {
  alarm_name          = "${local.project_name}-high-ec2-cpu"
  alarm_description   = "Triggers when average EC2 CPU utilization exceeds 80% for 2 minutes."
  namespace           = "AWS/EC2"
  metric_name         = "CPUUtilization"
  statistic           = "Average"
  period              = 60
  evaluation_periods  = 2
  threshold           = 80
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    AutoScalingGroupName = aws_autoscaling_group.app.name
  }

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "alb_5xx" {
  alarm_name          = "${local.project_name}-alb-target-5xx-errors"
  alarm_description   = "Triggers when backend EC2 instances return 5 or more HTTP 5XX errors in 1 minute."
  namespace           = "AWS/ApplicationELB"
  metric_name         = "HTTPCode_Target_5XX_Count"
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 5
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    TargetGroup  = aws_lb_target_group.app.arn_suffix
    LoadBalancer = aws_lb.app.arn_suffix
  }

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]
}

# ---------------------------------------------------------------------------
# 3. Unified CloudWatch Dashboard
# ---------------------------------------------------------------------------
locals {
  db_id = data.terraform_remote_state.foundation.outputs.db_instance_id

  base_widgets = [
    # Row 1: EC2 Health + System Resources (CPU, Memory, Disk)
    {
      type   = "metric"
      x      = 0
      y      = 0
      width  = 12
      height = 6
      properties = {
        title  = "1. EC2 & Target Group Health"
        region = local.aws_region
        stat   = "Average"
        period = 60
        view   = "timeSeries"
        metrics = [
          ["AWS/ApplicationELB", "HealthyHostCount", "TargetGroup", aws_lb_target_group.app.arn_suffix, "LoadBalancer", aws_lb.app.arn_suffix, { color = "#2ca02c", label = "Healthy EC2 Targets" }],
          [".", "UnHealthyHostCount", ".", ".", ".", ".", { color = "#d62728", label = "Unhealthy EC2 Targets" }],
          ["AWS/EC2", "StatusCheckFailed", "AutoScalingGroupName", aws_autoscaling_group.app.name, { stat = "Maximum", color = "#ff7f0e", label = "EC2 StatusCheckFailed" }]
        ]
      }
    },
    {
      type   = "metric"
      x      = 12
      y      = 0
      width  = 12
      height = 6
      properties = {
        title  = "2. EC2 System Resources (CPU, Memory & Disk %)"
        region = local.aws_region
        stat   = "Average"
        period = 60
        view   = "timeSeries"
        yAxis  = { left = { min = 0, max = 100 } }
        metrics = [
          ["AWS/EC2", "CPUUtilization", "AutoScalingGroupName", aws_autoscaling_group.app.name, { color = "#1f77b4", label = "CPU Utilization (%)" }],
          ["PhishingDetector/EC2", "mem_used_percent", "AutoScalingGroupName", aws_autoscaling_group.app.name, { color = "#9467bd", label = "Memory Used (%)" }],
          ["PhishingDetector/EC2", "disk_used_percent", "AutoScalingGroupName", aws_autoscaling_group.app.name, { color = "#17becf", label = "Disk Used (%)" }]
        ]
      }
    },
    # Row 2: ALB Request Volume + Success vs Failure Rates
    {
      type   = "metric"
      x      = 0
      y      = 6
      width  = 12
      height = 6
      properties = {
        title  = "3. ALB Request Volume & Response Latency"
        region = local.aws_region
        period = 60
        view   = "timeSeries"
        metrics = [
          ["AWS/ApplicationELB", "RequestCount", "LoadBalancer", aws_lb.app.arn_suffix, { stat = "Sum", color = "#1f77b4", label = "Total Requests" }],
          [".", "TargetResponseTime", ".", ".", { stat = "Average", yAxis = "right", color = "#ff7f0e", label = "Avg Latency (s)" }],
          [".", "TargetResponseTime", ".", ".", { stat = "p95", yAxis = "right", color = "#d62728", label = "P95 Latency (s)" }]
        ]
      }
    },
    {
      type   = "metric"
      x      = 12
      y      = 6
      width  = 12
      height = 6
      properties = {
        title  = "4. Request Outcomes (2XX Success vs 4XX/5XX Errors)"
        region = local.aws_region
        stat   = "Sum"
        period = 60
        view   = "timeSeries"
        metrics = [
          ["AWS/ApplicationELB", "HTTPCode_Target_2XX_Count", "TargetGroup", aws_lb_target_group.app.arn_suffix, "LoadBalancer", aws_lb.app.arn_suffix, { color = "#2ca02c", label = "2XX Success" }],
          [".", "HTTPCode_Target_4XX_Count", ".", ".", ".", ".", { color = "#ff7f0e", label = "4XX Client Errors" }],
          [".", "HTTPCode_Target_5XX_Count", ".", ".", ".", ".", { color = "#d62728", label = "5XX Target Errors" }],
          [".", "HTTPCode_ELB_5XX_Count", "LoadBalancer", aws_lb.app.arn_suffix, { color = "#8c564b", label = "5XX ALB Errors" }]
        ]
      }
    },
    # Row 3: RDS Database Health + Optional ElastiCache
    {
      type   = "metric"
      x      = 0
      y      = 12
      width  = 12
      height = 6
      properties = {
        title  = "5. Amazon RDS PostgreSQL (CPU & Active Connections)"
        region = local.aws_region
        stat   = "Average"
        period = 60
        view   = "timeSeries"
        metrics = [
          ["AWS/RDS", "CPUUtilization", "DBInstanceIdentifier", local.db_id, { color = "#1f77b4", label = "RDS CPU (%)" }],
          [".", "DatabaseConnections", ".", ".", { yAxis = "right", color = "#2ca02c", label = "Active Connections" }]
        ]
      }
    },
    # Row 4: Live Structured Application Logs via Logs Insights
    {
      type   = "log"
      x      = 0
      y      = 18
      width  = 24
      height = 7
      properties = {
        title  = "6. Live Application Logs (/phishing-detector/app)"
        region = local.aws_region
        view   = "table"
        query  = "SOURCE '${aws_cloudwatch_log_group.app.name}' | fields @timestamp, instance_id, level, message, path, status_code, risk_score, cache_hit, latency_ms | sort @timestamp desc | limit 30"
      }
    }
  ]

  redis_widget = var.enable_elasticache ? [
    {
      type   = "metric"
      x      = 12
      y      = 12
      width  = 12
      height = 6
      properties = {
        title  = "ElastiCache Redis (Cache Hits vs Misses)"
        region = local.aws_region
        stat   = "Sum"
        period = 60
        view   = "timeSeries"
        metrics = [
          ["AWS/ElastiCache", "CacheHits", "CacheClusterId", aws_elasticache_cluster.redis[0].id, { color = "#2ca02c", label = "Cache Hits" }],
          [".", "CacheMisses", ".", ".", { color = "#ff7f0e", label = "Cache Misses" }]
        ]
      }
    }
  ] : []

  alarms_widget = [
    {
      type   = "alarm"
      x      = 12
      y      = 12
      width  = 12
      height = 6
      properties = {
        title = "Active CloudWatch Alarms"
        alarms = [
          aws_cloudwatch_metric_alarm.unhealthy_hosts.arn,
          aws_cloudwatch_metric_alarm.high_cpu.arn,
          aws_cloudwatch_metric_alarm.alb_5xx.arn
        ]
      }
    }
  ]
}

resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = "${local.project_name}-observability"
  dashboard_body = var.enable_elasticache ? jsonencode({
    widgets = concat(local.base_widgets, local.redis_widget)
    }) : jsonencode({
    widgets = concat(local.base_widgets, local.alarms_widget)
  })
}
