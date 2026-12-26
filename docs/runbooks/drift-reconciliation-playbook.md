# Runbook: Handling Drift Detection Alerts (`dcv drift` Exit Code `2`)

1. Inspect `drift-report.md` (or JSON output) from the scheduled CI drift job to identify resources requiring `update`, `delete`, or `replace` reconciliation.
2. Check AWS CloudTrail for the out-of-band console/CLI mutation that caused the divergence.
3. Choose the remediation path:
   - **Accidental change:** Run `dcv verify` on the reconciliation plan and execute the approved manual `apply` stage to restore declarative state.
   - **Emergency hotfix:** Backport the attribute change into Git via PR so IaC converges cleanly without reverting an active incident mitigation.
