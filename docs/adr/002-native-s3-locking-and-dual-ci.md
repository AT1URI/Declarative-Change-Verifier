# ADR-002: Native S3 State Locking & Dual CI/CD Portability

## Context
Legacy Terraform state bootstraps hardcoded globally unique bucket names, provisioned separate DynamoDB lock tables unnecessarily on modern Terraform/OpenTofu 1.10+, and coupled validation to a single CI vendor.

## Decision
1. Parameterize the remote-state S3 bucket with KMS CMK encryption (key rotation enabled), versioning, 90-day noncurrent expiration, full Public Access Block, TLS-only bucket policy, and `prevent_destroy = true`.
2. Target OpenTofu/Terraform `>= 1.10.0` native S3 lockfiles (`use_lockfile = true`), removing extra DynamoDB infrastructure.
3. Provide both `.gitlab-ci.yml` (staged manual apply & scheduled drift job) and `.github/workflows/ci.yaml` (live dogfooding of `dcv` fixtures + Trivy IaC gates).
