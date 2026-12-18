# Private S3 Deployment Bucket + Automatic App Code Packaging
#
# Why S3 + archive_file?
# Works cleanly with private GitHub repos and requires no local Docker Desktop
# or hardcoded GitHub tokens. Running `terraform apply` automatically packages
# `app/` and `requirements.txt` and uploads them to a locked-down S3 bucket that
# EC2 instances download using their least-privilege IAM role.

resource "random_id" "bucket_suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "artifacts" {
  bucket        = "${local.project_name}-artifacts-${random_id.bucket_suffix.hex}"
  force_destroy = true # Ensures `terraform destroy` deletes the bucket cleanly
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

data "archive_file" "app_bundle" {
  type        = "zip"
  source_dir  = "${path.module}/../../app"
  output_path = "${path.module}/.build/app_bundle.zip"
  excludes = [
    "__pycache__",
    "detector/__pycache__",
    "backend/__pycache__",
    "tests/__pycache__",
    "tests",
    "*.pyc",
    "*.db",
  ]
}

resource "aws_s3_object" "app_bundle" {
  bucket = aws_s3_bucket.artifacts.id
  key    = "releases/app-${data.archive_file.app_bundle.output_md5}.zip"
  source = data.archive_file.app_bundle.output_path
  etag   = data.archive_file.app_bundle.output_md5
}

resource "aws_s3_object" "requirements" {
  bucket = aws_s3_bucket.artifacts.id
  key    = "releases/requirements-${filemd5("${path.module}/../../requirements.txt")}.txt"
  source = "${path.module}/../../requirements.txt"
  etag   = filemd5("${path.module}/../../requirements.txt")
}
