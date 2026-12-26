package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/AT1URI/declarative-change-verifier/apps/verifier/internal/policy"
)

func Render(ev policy.Evaluation, format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		raw, err := json.MarshalIndent(ev, "", "  ")
		if err != nil {
			return "", err
		}
		return string(raw) + "\n", nil
	case "markdown", "md":
		return renderMarkdown(ev), nil
	case "", "text":
		return renderText(ev), nil
	default:
		return "", fmt.Errorf("unsupported format %q (expected text, json, or markdown)", format)
	}
}

func renderText(ev policy.Evaluation) string {
	var b strings.Builder
	status := "PASS"
	if !ev.Passed {
		status = "FAIL"
	}
	fmt.Fprintf(&b, "DCV [%s] result=%s risk_score=%d/100\n", strings.ToUpper(ev.Mode), status, ev.RiskScore)
	fmt.Fprintf(&b, "changes: create=%d update=%d replace=%d delete=%d no-op=%d\n",
		ev.Counts.Create, ev.Counts.Update, ev.Counts.Replace, ev.Counts.Delete, ev.Counts.NoOp)
	if len(ev.Violations) == 0 {
		b.WriteString("violations: none\n")
		return b.String()
	}
	fmt.Fprintf(&b, "violations (%d):\n", len(ev.Violations))
	for _, v := range ev.Violations {
		fmt.Fprintf(&b, "  - [%s] %s (%s): %s\n", v.Severity, v.RuleID, v.Address, v.Message)
	}
	return b.String()
}

func renderMarkdown(ev policy.Evaluation) string {
	var b strings.Builder
	status := "PASS"
	if !ev.Passed {
		status = "BLOCKED"
	}
	fmt.Fprintf(&b, "### Declarative Change Verifier (`%s`): **%s**\n\n", ev.Mode, status)
	fmt.Fprintf(&b, "- **Risk Score:** `%d / 100`\n", ev.RiskScore)
	fmt.Fprintf(&b, "- **Planned Actions:** `+`%d create · `~`%d update · `-/+`%d replace · `-`%d delete\n\n",
		ev.Counts.Create, ev.Counts.Update, ev.Counts.Replace, ev.Counts.Delete)
	if len(ev.Violations) == 0 {
		b.WriteString("No policy or drift violations detected.\n")
		return b.String()
	}
	b.WriteString("| Severity | Rule | Resource | Detail |\n")
	b.WriteString("|---|---|---|---|\n")
	for _, v := range ev.Violations {
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s |\n", v.Severity, v.RuleID, v.Address, v.Message)
	}
	return b.String()
}
