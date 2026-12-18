variable "instance_type" {
  description = "Small, inexpensive EC2 instance type (t3.micro is ~$0.01/hr)."
  type        = string
  default     = "t3.micro"
}

variable "desired_capacity" {
  description = "Number of EC2 instances running behind the ALB across 2 Availability Zones."
  type        = number
  default     = 2
}

variable "min_size" {
  description = "Minimum EC2 instances maintained by the Auto Scaling Group."
  type        = number
  default     = 2
}

variable "max_size" {
  description = "Maximum EC2 instances allowed for scaling."
  type        = number
  default     = 3
}

variable "enable_elasticache" {
  description = "Deploy AWS ElastiCache (Redis) in private subnets for scan result caching (Bonus)."
  type        = bool
  default     = true
}

variable "redis_node_type" {
  description = "Small ElastiCache node type (~$0.016/hr)."
  type        = string
  default     = "cache.t4g.micro"
}

variable "alert_email" {
  description = "Optional email address to receive CloudWatch Alarm notifications via SNS."
  type        = string
  default     = ""
}

variable "gemini_api_key" {
  description = "Optional Gemini API key (pass via TF_VAR_gemini_api_key; never commit to Git)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "gemini_model" {
  description = "Gemini model used for contextual phishing analysis."
  type        = string
  default     = "gemini-2.5-flash"
}
