# ADR-001: Deterministic Plan-JSON Admission Control & Blast-Radius Scoring

## Context
Manual PR reviews of verbose `tofu plan` logs routinely miss destructive replacements, unencrypted databases, missing cost-center tags, and `0.0.0.0/0` admin/DB ingress rules.

## Decision
1. Evaluate structured `tofu show -json <tfplan>` artifacts with a zero-dependency Go CLI (`dcv`) before any `apply` stage can unlock.
2. Separate runtime errors (exit `1`) from deterministic policy/drift violations (exit `2`), emitting PR-ready Markdown, JSON, and human-readable text reports with a capped `0–100` risk score.
3. Ship matching OPA/Rego rules in `policies/opentofu_admission.rego` for organizations already standardized on Conftest/OPA.
