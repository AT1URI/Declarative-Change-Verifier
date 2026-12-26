variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "state_bucket_name" {
  type        = string
  description = "Globally unique S3 bucket name for encrypted OpenTofu state + native lockfiles"
}

variable "environment" {
  type    = string
  default = "shared"
}
