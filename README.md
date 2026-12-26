<div align="center">

# Declarative Change Verifier (`dcv`)

**Pre-Apply Plan-JSON Admission Control • Blast-Radius Scoring • Drift Reconciliation • KMS State Bootstrap • GitLab CI & GitHub Actions**

[![CI - Go Race Test, Admission Smoke & Trivy IaC](https://github.com/AT1URI/declarative-change-verifier/actions/workflows/ci.yaml/badge.svg?branch=main)](https://github.com/AT1URI/declarative-change-verifier/actions/workflows/ci.yaml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

![Go](https://img.shields.io/badge/Go-1.27_Stdlib_(Zero_Deps)-00ADD8?logo=go&logoColor=white)
![OpenTofu](https://img.shields.io/badge/IaC-OpenTofu_1.10%2B-FFDA18?logo=terraform&logoColor=black)
![OPA](https://img.shields.io/badge/Policy-OPA_%2F_Rego-7D9199)
![GitLab CI](https://img.shields.io/badge/Pipeline-GitLab_CI-FC6D26?logo=gitlab&logoColor=white)
![AWS S3](https://img.shields.io/badge/State-KMS_S3_Native_Lock-FF9900?logo=amazonaws&logoColor=white)
![Trivy](https://img.shields.io/badge/Security-Trivy_IaC_Gate-1904DA)

</div>

---

> Raw `tofu plan` diffs hide catastrophic mistakes inside hundreds of lines of terminal output — a stray `0.0.0.0/0` SSH rule, an unencrypted database, a missing cost-center tag, or a silent resource replacement.
> **`declarative-change-verifier` (`dcv`)** treats every OpenTofu/Terraform plan JSON like an admission-control transaction: computing a deterministic **0–100 risk score**, blocking policy and blast-radius violations with **exit code `2`**, detecting **out-of-band state drift**, and pairing with **OPA/Rego rules**, a **KMS-encrypted native-lock S3 state bootstrap**, and **GitLab CI + GitHub Actions** workflows.

---

## Architecture

### Pre-Apply Admission & Drift Verification Pipeline

```mermaid
flowchart LR
  PR["Git MR / Scheduled Trigger"] --> Plan["OpenTofu Plan -> tfplan.json"]
  Plan --> DCV["dcv CLI (Go 1.27 Stdlib, Zero Deps)"]
  Rego["OPA / Rego Rules (policies/)"] -.->|"Portable Conftest Option"| Plan
  DCV -->|"Exit 0 (PASS)"| Apply["Manual Apply Gate"]
  DCV -->|"Exit 2 (BLOCKED)"| Report["PR Markdown / JSON Report"]
  Apply --> State[("KMS-Encrypted S3 State + Native Lockfile")]
  Schedule["Scheduled Drift Check"] --> DCV
```

---

## Admission Rules & Guarantees

| Rule ID | Severity | Guarantee Enforced |
|---|---|---|
| `no_wildcard_sensitive_ingress` | `CRITICAL` | Blocks `0.0.0.0/0` or `::/0` ingress touching ports `22`, `3389`, `3306`, `5432`, `6379`, `27017` (or protocol `-1`/`all`) |
| `public_db_forbidden` | `CRITICAL` | Blocks `aws_db_instance` / `aws_rds_cluster_instance` with `publicly_accessible = true` |
| `storage_encryption_required` | `HIGH` | Blocks unencrypted RDS/Aurora/EBS storage (`storage_encrypted = false` / `encrypted = false`) |
| `blast_radius_deletes` | `HIGH` | Blocks plans exceeding `-max-deletes` (default `0`) |
| `blast_radius_replaces` | `HIGH` | Blocks plans exceeding `-max-replaces` (default `2`) |
| `mandatory_tags_present` | `MEDIUM` | Enforces required tags (`Project`, `Environment`) on taggable AWS resources (`after_unknown` safe) |
| `state_drift_detected` | `CRITICAL`/`MEDIUM` | Flags silent out-of-band `update`, `delete`, or `replace` drift during `dcv drift` |

---

## Verified Local Checks

| Check | Command | Observed Result |
|---|---|---|
| Go Format & Vet | `gofmt -w .` + `go vet ./...` | **Passed** (`exit 0`) |
| Go Race & Policy Tests | `go test -race -v -cover ./...` | **3/3 tests passed with `-race`** (`82.7%` coverage in `internal/policy`) |
| CLI Exit Code Smoke Tests | `dcv verify` / `dcv drift` on 3 fixtures | `safe_plan.json` → **exit `0`** (`4/100`), `unsafe_plan.json` → **exit `2`** (`5` violations, `100/100`), `drift_plan.json` → **exit `2`** (`2` drifts, `70/100`) |
| Static Linux Binary | `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build` | **Compiled cleanly** (`2,670,752` bytes, ~2.5 MiB, zero external deps) |
| YAML & Hygiene Scan | Python `yaml.safe_load_all` + legacy scan | **2/2 YAML valid, 0 legacy traces** |

---

## Quickstart

```bash
# Build & test dcv
make test
make build

# Verify a clean plan (exit 0)
./apps/verifier/bin/dcv verify -plan apps/verifier/testdata/safe_plan.json -format markdown

# Block an unsafe plan (exit 2)
./apps/verifier/bin/dcv verify -plan apps/verifier/testdata/unsafe_plan.json -format text

# Detect out-of-band drift (exit 2)
./apps/verifier/bin/dcv drift -plan apps/verifier/testdata/drift_plan.json -format text
```

---

## Architecture Decision Records & Runbooks

- [ADR-001: Deterministic Plan-JSON Admission Control & Blast-Radius Scoring](docs/adr/001-deterministic-plan-admission-and-blast-radius.md)
- [ADR-002: Native S3 State Locking & Dual CI/CD Portability](docs/adr/002-native-s3-locking-and-dual-ci.md)
- [Runbook: Handling Drift Detection Alerts (`dcv drift` Exit Code `2`)](docs/runbooks/drift-reconciliation-playbook.md)

---

## License

MIT License — see [`LICENSE`](LICENSE) for details.
