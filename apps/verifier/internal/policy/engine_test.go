package policy

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/AT1URI/declarative-change-verifier/apps/verifier/internal/plan"
)

func TestEvaluateSafePlanPasses(t *testing.T) {
	p, err := plan.Load(filepath.Join("..", "..", "testdata", "safe_plan.json"))
	if err != nil {
		t.Fatalf("load safe plan: %v", err)
	}
	ev := Evaluate(p, DefaultOptions())
	if !ev.Passed {
		t.Fatalf("expected safe plan to pass, got violations: %+v", ev.Violations)
	}
	if ev.Counts.Create != 2 || ev.Counts.Delete != 0 {
		t.Fatalf("unexpected counts: %+v", ev.Counts)
	}
}

func TestEvaluateUnsafePlanBlocksAllViolations(t *testing.T) {
	p, err := plan.Load(filepath.Join("..", "..", "testdata", "unsafe_plan.json"))
	if err != nil {
		t.Fatalf("load unsafe plan: %v", err)
	}
	ev := Evaluate(p, DefaultOptions())
	if ev.Passed {
		t.Fatal("expected unsafe plan to fail admission")
	}

	gotRules := make(map[string]bool)
	for _, v := range ev.Violations {
		gotRules[v.RuleID] = true
	}
	for _, want := range []string{
		"no_wildcard_sensitive_ingress",
		"storage_encryption_required",
		"public_db_forbidden",
		"mandatory_tags_present",
		"blast_radius_deletes",
	} {
		if !gotRules[want] {
			t.Errorf("expected violation rule %q in %+v", want, ev.Violations)
		}
	}
	if ev.RiskScore != 100 {
		t.Errorf("expected risk score capped at 100, got %d", ev.RiskScore)
	}
}

func TestDetectDriftFlagsOutOfBandChanges(t *testing.T) {
	p, err := plan.Load(filepath.Join("..", "..", "testdata", "drift_plan.json"))
	if err != nil {
		t.Fatalf("load drift plan: %v", err)
	}
	ev := DetectDrift(p)
	if ev.Passed {
		t.Fatal("expected drift plan to fail drift check")
	}
	if ev.Counts.Update != 1 || ev.Counts.Delete != 1 || ev.Counts.NoOp != 1 {
		t.Fatalf("unexpected drift counts: %+v", ev.Counts)
	}
	var sawCritical bool
	for _, v := range ev.Violations {
		if v.Severity == SeverityCritical && strings.Contains(v.Address, "deleted_rule") {
			sawCritical = true
		}
	}
	if !sawCritical {
		t.Fatalf("expected critical drift violation for deleted rule, got %+v", ev.Violations)
	}
}
