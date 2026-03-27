###############################################################################
# DevSecOps POC — AWS Container Infrastructure
# Provisions: EKS node group, ECR (scan-on-push + KMS), IRSA role, KMS key
###############################################################################

terraform {
  required_version = ">= 1.7.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.40"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.27"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
  }

  backend "s3" {
    bucket         = "devsecops-poc-terraform-state"
    key            = "devsecops-poc/terraform.tfstate"
    region         = "eu-west-2"
    encrypt        = true
    dynamodb_table = "devsecops-poc-terraform-locks"
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "devsecops-poc"
      Environment = var.environment
      ManagedBy   = "terraform"
      Owner       = "platform-team"
      CostCentre  = "engineering"
    }
  }
}

###############################################################################
# Variables
###############################################################################

variable "aws_region" {
  description = "AWS region to deploy all resources into"
  type        = string
  default     = "eu-west-2"
}

variable "cluster_name" {
  description = "Name of the EKS cluster"
  type        = string
  default     = "devsecops-poc"
}

variable "environment" {
  description = "Deployment environment (dev / staging / production)"
  type        = string
  default     = "production"

  validation {
    condition     = contains(["dev", "staging", "production"], var.environment)
    error_message = "environment must be one of: dev, staging, production."
  }
}

variable "node_group_desired_size" {
  description = "Desired number of worker nodes in the EKS managed node group"
  type        = number
  default     = 2
}

variable "node_group_min_size" {
  description = "Minimum number of worker nodes"
  type        = number
  default     = 1
}

variable "node_group_max_size" {
  description = "Maximum number of worker nodes"
  type        = number
  default     = 4
}

variable "node_instance_types" {
  description = "EC2 instance types for the EKS managed node group"
  type        = list(string)
  default     = ["t3.medium"]
}

variable "app_namespace" {
  description = "Kubernetes namespace the application runs in (used in IRSA trust policy)"
  type        = string
  default     = "devsecops-app"
}

variable "app_service_account" {
  description = "Kubernetes service account name (used in IRSA trust policy)"
  type        = string
  default     = "devsecops-app-sa"
}

###############################################################################
# Data Sources
###############################################################################

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

# Retrieve the existing EKS cluster OIDC issuer URL for IRSA setup
data "aws_eks_cluster" "this" {
  name = var.cluster_name
}

data "aws_eks_cluster_auth" "this" {
  name = var.cluster_name
}

# Fetch the OIDC provider thumbprint automatically
data "tls_certificate" "oidc" {
  url = data.aws_eks_cluster.this.identity[0].oidc[0].issuer
}

# IAM policy document for IRSA trust relationship
data "aws_iam_policy_document" "irsa_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type = "Federated"
      identifiers = [
        "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/${local.oidc_issuer}"
      ]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.oidc_issuer}:sub"
      # Restrict trust to the exact namespace:serviceaccount combination
      values   = ["system:serviceaccount:${var.app_namespace}:${var.app_service_account}"]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.oidc_issuer}:aud"
      values   = ["sts.amazonaws.com"]
    }
  }
}

# IAM policy document — least-privilege permissions for the application
data "aws_iam_policy_document" "app_permissions" {
  # Allow reading secrets from Secrets Manager (named secrets only)
  statement {
    sid     = "SecretsManagerReadOnly"
    effect  = "Allow"
    actions = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    resources = [
      "arn:${data.aws_partition.current.partition}:secretsmanager:${var.aws_region}:${data.aws_caller_identity.current.account_id}:secret:devsecops-poc/*"
    ]
  }

  # Allow ECR pull (required for the pod's image pull if using IRSA-based auth)
  statement {
    sid    = "ECRPullAccess"
    effect = "Allow"
    actions = [
      "ecr:GetAuthorizationToken",
      "ecr:BatchCheckLayerAvailability",
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchGetImage"
    ]
    resources = ["*"]   # GetAuthorizationToken does not support resource restrictions
  }

  # Allow KMS decrypt for encrypted secrets
  statement {
    sid     = "KMSDecrypt"
    effect  = "Allow"
    actions = ["kms:Decrypt", "kms:DescribeKey"]
    resources = [aws_kms_key.secrets.arn]
  }
}

###############################################################################
# Locals
###############################################################################

locals {
  oidc_issuer = replace(
    data.aws_eks_cluster.this.identity[0].oidc[0].issuer,
    "https://",
    ""
  )

  common_tags = {
    Project     = "devsecops-poc"
    Environment = var.environment
    ManagedBy   = "terraform"
  }
}

###############################################################################
# KMS Key — Kubernetes Secrets & ECR Encryption
###############################################################################

resource "aws_kms_key" "secrets" {
  description             = "KMS CMK for devsecops-poc Kubernetes secrets and ECR image encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true   # Automatic annual key rotation
  multi_region            = false

  tags = merge(local.common_tags, {
    Name = "${var.cluster_name}-secrets-kms"
  })
}

resource "aws_kms_alias" "secrets" {
  name          = "alias/${var.cluster_name}-secrets"
  target_key_id = aws_kms_key.secrets.key_id
}

###############################################################################
# EKS Managed Node Group
###############################################################################

module "eks_node_group" {
  source  = "terraform-aws-modules/eks/aws//modules/eks-managed-node-group"
  version = "~> 20.0"

  name            = "${var.cluster_name}-node-group"
  cluster_name    = var.cluster_name
  cluster_version = data.aws_eks_cluster.this.version

  subnet_ids = data.aws_eks_cluster.this.resources_vpc_config[0].subnet_ids

  min_size     = var.node_group_min_size
  max_size     = var.node_group_max_size
  desired_size = var.node_group_desired_size

  instance_types = var.node_instance_types

  # Use the latest EKS-optimised AL2 AMI — patched automatically
  ami_type = "AL2_x86_64"

  # Disk configuration — encrypted with KMS
  block_device_mappings = {
    xvda = {
      device_name = "/dev/xvda"
      ebs = {
        volume_size           = 50
        volume_type           = "gp3"
        encrypted             = true
        kms_key_id            = aws_kms_key.secrets.arn
        delete_on_termination = true
      }
    }
  }

  # IMDSv2 required — prevents SSRF-based metadata credential theft
  metadata_options = {
    http_endpoint               = "enabled"
    http_tokens                 = "required"   # IMDSv2 only
    http_put_response_hop_limit = 1            # Prevent container metadata theft
    instance_metadata_tags      = "disabled"
  }

  labels = {
    role        = "application"
    environment = var.environment
  }

  tags = local.common_tags
}

###############################################################################
# ECR Repository — with native scan-on-push and KMS encryption
###############################################################################

resource "aws_ecr_repository" "app" {
  name                 = "${var.cluster_name}/app"
  image_tag_mutability = "IMMUTABLE"   # Tags cannot be overwritten

  # Enable AWS Inspector native vulnerability scanning on every push
  image_scanning_configuration {
    scan_on_push = true
  }

  # Encrypt all images with the customer-managed KMS key
  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.secrets.arn
  }

  tags = merge(local.common_tags, {
    Name = "${var.cluster_name}-app-ecr"
  })
}

# ECR lifecycle policy — retain last 10 images, expire untagged images after 7 days
resource "aws_ecr_lifecycle_policy" "app" {
  repository = aws_ecr_repository.app.name

  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Remove untagged images after 7 days"
        selection = {
          tagStatus   = "untagged"
          countType   = "sinceImagePushed"
          countUnit   = "days"
          countNumber = 7
        }
        action = { type = "expire" }
      },
      {
        rulePriority = 2
        description  = "Keep only the last 10 tagged images"
        selection = {
          tagStatus     = "tagged"
          tagPrefixList = ["v", "sha-"]
          countType     = "imageCountMoreThan"
          countNumber   = 10
        }
        action = { type = "expire" }
      }
    ]
  })
}

# ECR repository policy — restrict pull to IRSA role only
resource "aws_ecr_repository_policy" "app" {
  repository = aws_ecr_repository.app.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowIRSAPull"
        Effect = "Allow"
        Principal = {
          AWS = aws_iam_role.irsa.arn
        }
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:GetDownloadUrlForLayer",
          "ecr:BatchGetImage"
        ]
      }
    ]
  })
}

###############################################################################
# OIDC Identity Provider for IRSA
###############################################################################

resource "aws_iam_openid_connect_provider" "eks" {
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = [data.tls_certificate.oidc.certificates[0].sha1_fingerprint]
  url             = data.aws_eks_cluster.this.identity[0].oidc[0].issuer

  tags = merge(local.common_tags, {
    Name = "${var.cluster_name}-oidc-provider"
  })
}

###############################################################################
# IAM Role for Service Account (IRSA)
###############################################################################

resource "aws_iam_role" "irsa" {
  name               = "${var.cluster_name}-irsa-role"
  assume_role_policy = data.aws_iam_policy_document.irsa_trust.json
  description        = "IRSA role for devsecops-poc application — no long-lived credentials"

  # Prevent permission boundary bypass
  max_session_duration = 3600   # 1 hour maximum

  tags = merge(local.common_tags, {
    Name = "${var.cluster_name}-irsa-role"
  })
}

resource "aws_iam_policy" "app_permissions" {
  name        = "${var.cluster_name}-app-policy"
  description = "Least-privilege policy for devsecops-poc application (Secrets Manager, ECR, KMS)"
  policy      = data.aws_iam_policy_document.app_permissions.json

  tags = local.common_tags
}

resource "aws_iam_role_policy_attachment" "app_permissions" {
  role       = aws_iam_role.irsa.name
  policy_arn = aws_iam_policy.app_permissions.arn
}

###############################################################################
# Outputs
###############################################################################

output "ecr_repository_url" {
  description = "Full ECR repository URL for docker push/pull"
  value       = aws_ecr_repository.app.repository_url
}

output "ecr_repository_arn" {
  description = "ARN of the ECR repository"
  value       = aws_ecr_repository.app.arn
}

output "irsa_role_arn" {
  description = "ARN of the IRSA role — use in ServiceAccount annotation"
  value       = aws_iam_role.irsa.arn
}

output "kms_key_arn" {
  description = "ARN of the KMS key used for secrets and ECR encryption"
  value       = aws_kms_key.secrets.arn
}

output "kms_key_id" {
  description = "ID of the KMS key"
  value       = aws_kms_key.secrets.key_id
}

output "oidc_provider_arn" {
  description = "ARN of the EKS OIDC identity provider"
  value       = aws_iam_openid_connect_provider.eks.arn
}

output "service_account_annotation" {
  description = "Annotation to add to the Kubernetes ServiceAccount for IRSA"
  value       = "eks.amazonaws.com/role-arn: ${aws_iam_role.irsa.arn}"
}
