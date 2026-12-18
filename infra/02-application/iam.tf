# Least-Privilege IAM Role & Instance Profile for EC2 Application Servers
#
# Permissions granted (and nothing more):
# 1. AmazonSSMManagedInstanceCore  -> Secure shell via SSM Session Manager (no SSH port 22!)
# 2. CloudWatchAgentServerPolicy   -> Publish CPU/Memory/Disk metrics & app logs to CloudWatch
# 3. Inline policy                 -> Read ONLY our RDS secret + ONLY our S3 artifact bucket

data "aws_iam_policy_document" "ec2_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ec2_app" {
  name               = "${local.project_name}-ec2-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume_role.json
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.ec2_app.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy_attachment" "cloudwatch_agent" {
  role       = aws_iam_role.ec2_app.name
  policy_arn = "arn:aws:iam::aws:policy/CloudWatchAgentServerPolicy"
}

data "aws_iam_policy_document" "app_least_privilege" {
  statement {
    sid       = "ReadSpecificRdsSecretOnly"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [data.terraform_remote_state.foundation.outputs.db_secret_arn]
  }

  statement {
    sid       = "ReadAppBundleFromArtifactBucketOnly"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.artifacts.arn}/releases/*"]
  }
}

resource "aws_iam_role_policy" "app_least_privilege" {
  name   = "${local.project_name}-least-privilege-policy"
  role   = aws_iam_role.ec2_app.id
  policy = data.aws_iam_policy_document.app_least_privilege.json
}

resource "aws_iam_instance_profile" "ec2_app" {
  name = "${local.project_name}-ec2-profile"
  role = aws_iam_role.ec2_app.name
}
