# Application Load Balancer + Multi-AZ Auto Scaling Group (2x EC2 Instances)

data "aws_ssm_parameter" "al2023_ami" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_lb" "app" {
  name               = "${local.project_name}-alb"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [data.terraform_remote_state.foundation.outputs.alb_security_group_id]
  subnets            = data.terraform_remote_state.foundation.outputs.public_subnet_ids

  enable_deletion_protection = false

  tags = {
    Name = "${local.project_name}-alb"
  }
}

resource "aws_lb_target_group" "app" {
  name                 = "${local.project_name}-tg"
  port                 = local.app_port
  protocol             = "HTTP"
  vpc_id               = data.terraform_remote_state.foundation.outputs.vpc_id
  deregistration_delay = 30

  health_check {
    enabled             = true
    path                = "/health"
    protocol            = "HTTP"
    port                = "traffic-port"
    healthy_threshold   = 2
    unhealthy_threshold = 2
    timeout             = 5
    interval            = 15
    matcher             = "200"
  }

  tags = {
    Name = "${local.project_name}-tg"
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.app.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

resource "aws_launch_template" "app" {
  name_prefix            = "${local.project_name}-lt-"
  image_id               = data.aws_ssm_parameter.al2023_ami.value
  instance_type          = var.instance_type
  update_default_version = true

  iam_instance_profile {
    arn = aws_iam_instance_profile.ec2_app.arn
  }

  vpc_security_group_ids = [
    data.terraform_remote_state.foundation.outputs.app_security_group_id
  ]

  # Enforce IMDSv2 for instance metadata security
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  monitoring {
    enabled = true # Detailed 1-minute EC2 CloudWatch monitoring
  }

  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size           = 16
      volume_type           = "gp3"
      encrypted             = true
      delete_on_termination = true
    }
  }

  user_data = base64encode(templatefile("${path.module}/user_data.sh.tftpl", {
    aws_region          = local.aws_region
    project_name        = local.project_name
    app_port            = local.app_port
    artifact_bucket     = aws_s3_bucket.artifacts.bucket
    app_bundle_key      = aws_s3_object.app_bundle.key
    requirements_key    = aws_s3_object.requirements.key
    db_secret_arn       = data.terraform_remote_state.foundation.outputs.db_secret_arn
    redis_url           = local.redis_url
    gemini_api_key      = var.gemini_api_key
    gemini_model        = var.gemini_model
    app_log_group       = aws_cloudwatch_log_group.app.name
    bootstrap_log_group = aws_cloudwatch_log_group.bootstrap.name
  }))

  tag_specifications {
    resource_type = "instance"
    tags = {
      Name = "${local.project_name}-ec2"
    }
  }

  depends_on = [
    aws_s3_object.app_bundle,
    aws_s3_object.requirements,
    aws_cloudwatch_log_group.app,
    aws_cloudwatch_log_group.bootstrap,
  ]
}

resource "aws_autoscaling_group" "app" {
  name                      = "${local.project_name}-asg"
  vpc_zone_identifier       = data.terraform_remote_state.foundation.outputs.public_subnet_ids
  target_group_arns         = [aws_lb_target_group.app.arn]
  desired_capacity          = var.desired_capacity
  min_size                  = var.min_size
  max_size                  = var.max_size
  health_check_type         = "ELB"
  health_check_grace_period = 240
  enabled_metrics = [
    "GroupMinSize",
    "GroupMaxSize",
    "GroupDesiredCapacity",
    "GroupInServiceInstances",
    "GroupTotalInstances",
  ]

  launch_template {
    id      = aws_launch_template.app.id
    version = aws_launch_template.app.latest_version
  }

  instance_refresh {
    strategy = "Rolling"
    preferences {
      min_healthy_percentage = 50
    }
  }

  tag {
    key                 = "Name"
    value               = "${local.project_name}-ec2"
    propagate_at_launch = true
  }

  tag {
    key                 = "Project"
    value               = local.project_name
    propagate_at_launch = true
  }
}
