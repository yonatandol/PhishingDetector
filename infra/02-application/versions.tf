terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.5"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

# Read outputs directly from Layer 1 (01-foundation) so no IDs need manual copying
data "terraform_remote_state" "foundation" {
  backend = "local"

  config = {
    path = "${path.module}/../01-foundation/terraform.tfstate"
  }
}

locals {
  aws_region   = data.terraform_remote_state.foundation.outputs.aws_region
  project_name = data.terraform_remote_state.foundation.outputs.project_name
  environment  = data.terraform_remote_state.foundation.outputs.environment
  app_port     = data.terraform_remote_state.foundation.outputs.app_port
}

provider "aws" {
  region = local.aws_region

  default_tags {
    tags = {
      Project     = local.project_name
      Environment = local.environment
      ManagedBy   = "Terraform"
      Layer       = "02-application"
    }
  }
}
