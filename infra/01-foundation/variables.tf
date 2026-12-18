variable "aws_region" {
  description = "AWS region to deploy all resources into."
  type        = string
  default     = "eu-north-1"
}

variable "project_name" {
  description = "Short project prefix used in resource names and tags."
  type        = string
  default     = "phishing-detector"
}

variable "environment" {
  description = "Environment tag (e.g., demo, dev, prod)."
  type        = string
  default     = "demo"
}

variable "vpc_cidr" {
  description = "CIDR block for the VPC."
  type        = string
  default     = "10.0.0.0/16"
}

variable "db_name" {
  description = "Initial PostgreSQL database name."
  type        = string
  default     = "phishing_db"
}

variable "db_username" {
  description = "Master username for RDS PostgreSQL."
  type        = string
  default     = "phishadmin"
}

variable "db_instance_class" {
  description = "Small, inexpensive RDS instance class to stay well within the $100 AWS Free Plan credit."
  type        = string
  default     = "db.t4g.micro"
}

variable "app_port" {
  description = "Port on which the FastAPI application listens inside EC2."
  type        = number
  default     = 8000
}
