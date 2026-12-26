package policy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/AT1URI/declarative-change-verifier/apps/verifier/internal/plan"
)

var sensitivePorts = []int{22, 3389, 3306, 5432, 6379, 27017}

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
)

type Violation struct {
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	Address  string   `json:"address"`
	Message  string   `json:"message"`
}

type Counts struct {
	Create  int `json:"create"`
	Update  int `json:"update"`
	Delete  int `json:"delete"`
	Replace int `json:"replace"`
	NoOp    int `json:"no_op"`
}

type Options struct {
	MaxDeletes   int
	MaxReplaces  int
	RequiredTags []string
}

type Evaluation struct {
	Mode       string      `json:"mode"`
	Passed     bool        `json:"passed"`
	RiskScore  int         `json:"risk_score"`
	Counts     Counts      `json:"counts"`
	Violations []Violation `json:"violations"`
}

func DefaultOptions() Options {
	return Options{
		MaxDeletes:   0,
		MaxReplaces:  2,
		RequiredTags: []string{"Project", "Environment"},
	}
}

func Evaluate(p plan.Plan, opts Options) Evaluation {
	ev := Evaluation{
		Mode:   "verify",
		Passed: true,
	}

	var violations []Violation
	for _, rc := range p.ResourceChanges {
		kind := rc.Change.Kind()
		switch kind {
		case plan.ActionCreate:
			ev.Counts.Create++
		case plan.ActionUpdate:
			ev.Counts.Update++
		case plan.ActionDelete:
			ev.Counts.Delete++
		case plan.ActionReplace:
			ev.Counts.Replace++
		default:
			ev.Counts.NoOp++
		}

		if kind == plan.ActionNoOp || kind == plan.ActionDelete || kind == plan.ActionRead {
			continue
		}

		after := rc.Change.After
		if after == nil {
			continue
		}

		if v := checkWildcardSensitiveIngress(rc.Address, rc.Type, after); v != nil {
			violations = append(violations, *v)
		}
		if v := checkStorageEncryption(rc.Address, rc.Type, after); v != nil {
			violations = append(violations, *v)
		}
		if v := checkPublicDB(rc.Address, rc.Type, after); v != nil {
			violations = append(violations, *v)
		}
		if v := checkMandatoryTags(rc.Address, rc.Type, after, rc.Change.AfterUnknown, opts.RequiredTags); v != nil {
			violations = append(violations, *v)
		}
	}

	if ev.Counts.Delete > opts.MaxDeletes {
		violations = append(violations, Violation{
			RuleID:   "blast_radius_deletes",
			Severity: SeverityHigh,
			Address:  "<plan>",
			Message:  fmt.Sprintf("delete count %d exceeds limit %d", ev.Counts.Delete, opts.MaxDeletes),
		})
	}
	if ev.Counts.Replace > opts.MaxReplaces {
		violations = append(violations, Violation{
			RuleID:   "blast_radius_replaces",
			Severity: SeverityHigh,
			Address:  "<plan>",
			Message:  fmt.Sprintf("replace count %d exceeds limit %d", ev.Counts.Replace, opts.MaxReplaces),
		})
	}

	sort.Slice(violations, func(i, j int) bool {
		if violations[i].RuleID != violations[j].RuleID {
			return violations[i].RuleID < violations[j].RuleID
		}
		return violations[i].Address < violations[j].Address
	})

	ev.Violations = violations
	ev.RiskScore = computeRiskScore(ev.Counts, violations)
	ev.Passed = len(violations) == 0
	return ev
}

func DetectDrift(p plan.Plan) Evaluation {
	ev := Evaluation{
		Mode:   "drift",
		Passed: true,
	}
	var violations []Violation

	for _, rc := range p.ResourceChanges {
		kind := rc.Change.Kind()
		switch kind {
		case plan.ActionCreate:
			ev.Counts.Create++
		case plan.ActionUpdate:
			ev.Counts.Update++
		case plan.ActionDelete:
			ev.Counts.Delete++
		case plan.ActionReplace:
			ev.Counts.Replace++
		default:
			ev.Counts.NoOp++
			continue
		}

		if kind == plan.ActionRead {
			continue
		}

		violations = append(violations, Violation{
			RuleID:   "state_drift_detected",
			Severity: driftSeverity(kind),
			Address:  rc.Address,
			Message:  fmt.Sprintf("out-of-band drift requires %s reconciliation", kind),
		})
	}

	sort.Slice(violations, func(i, j int) bool {
		return violations[i].Address < violations[j].Address
	})

	ev.Violations = violations
	ev.RiskScore = computeRiskScore(ev.Counts, violations)
	ev.Passed = len(violations) == 0
	return ev
}

func driftSeverity(kind plan.ActionKind) Severity {
	switch kind {
	case plan.ActionDelete, plan.ActionReplace:
		return SeverityCritical
	default:
		return SeverityMedium
	}
}

func computeRiskScore(c Counts, vs []Violation) int {
	score := c.Create*2 + c.Update*5 + c.Replace*15 + c.Delete*25
	for _, v := range vs {
		switch v.Severity {
		case SeverityCritical:
			score += 30
		case SeverityHigh:
			score += 20
		case SeverityMedium:
			score += 10
		}
	}
	if score > 100 {
		return 100
	}
	return score
}

func checkWildcardSensitiveIngress(addr, resType string, after map[string]any) *Violation {
	switch resType {
	case "aws_vpc_security_group_ingress_rule", "aws_security_group_rule":
		if resType == "aws_security_group_rule" {
			if dir, ok := after["type"].(string); ok && dir != "ingress" {
				return nil
			}
		}
		if hasWildcardCIDR(after) && touchesSensitivePort(after) {
			return &Violation{
				RuleID:   "no_wildcard_sensitive_ingress",
				Severity: SeverityCritical,
				Address:  addr,
				Message:  "wildcard ingress (0.0.0.0/0 or ::/0) exposes a sensitive admin/database port",
			}
		}
	}
	return nil
}

func hasWildcardCIDR(after map[string]any) bool {
	if s, ok := after["cidr_ipv4"].(string); ok && strings.TrimSpace(s) == "0.0.0.0/0" {
		return true
	}
	if s, ok := after["cidr_ipv6"].(string); ok && strings.TrimSpace(s) == "::/0" {
		return true
	}
	for _, field := range []string{"cidr_blocks", "ipv6_cidr_blocks"} {
		if list, ok := after[field].([]any); ok {
			for _, item := range list {
				if s, ok := item.(string); ok && (s == "0.0.0.0/0" || s == "::/0") {
					return true
				}
			}
		}
	}
	return false
}

func touchesSensitivePort(after map[string]any) bool {
	proto, _ := after["ip_protocol"].(string)
	if proto == "" {
		proto, _ = after["protocol"].(string)
	}
	if proto == "-1" || strings.EqualFold(proto, "all") {
		return true
	}

	fromFloat, okFrom := after["from_port"].(float64)
	toFloat, okTo := after["to_port"].(float64)
	if !okFrom || !okTo {
		return false
	}
	from, to := int(fromFloat), int(toFloat)
	for _, p := range sensitivePorts {
		if from <= p && p <= to {
			return true
		}
	}
	return false
}

func checkStorageEncryption(addr, resType string, after map[string]any) *Violation {
	switch resType {
	case "aws_db_instance", "aws_rds_cluster":
		if enc, ok := after["storage_encrypted"].(bool); ok && !enc {
			return &Violation{
				RuleID:   "storage_encryption_required",
				Severity: SeverityHigh,
				Address:  addr,
				Message:  "database storage_encrypted must be true",
			}
		}
	case "aws_ebs_volume":
		if enc, ok := after["encrypted"].(bool); ok && !enc {
			return &Violation{
				RuleID:   "storage_encryption_required",
				Severity: SeverityHigh,
				Address:  addr,
				Message:  "EBS volume encrypted must be true",
			}
		}
	}
	return nil
}

func checkPublicDB(addr, resType string, after map[string]any) *Violation {
	switch resType {
	case "aws_db_instance", "aws_rds_cluster_instance":
		if pub, ok := after["publicly_accessible"].(bool); ok && pub {
			return &Violation{
				RuleID:   "public_db_forbidden",
				Severity: SeverityCritical,
				Address:  addr,
				Message:  "database instances must not be publicly_accessible",
			}
		}
	}
	return nil
}

func checkMandatoryTags(addr, resType string, after, afterUnknown map[string]any, required []string) *Violation {
	if len(required) == 0 || !isTaggableAWSResource(resType) {
		return nil
	}
	if afterUnknown != nil {
		if unk, ok := afterUnknown["tags"].(bool); ok && unk {
			return nil
		}
	}

	tagsMap, _ := after["tags"].(map[string]any)
	var missing []string
	for _, req := range required {
		val, exists := tagsMap[req]
		s, isStr := val.(string)
		if !exists || !isStr || strings.TrimSpace(s) == "" {
			missing = append(missing, req)
		}
	}
	if len(missing) > 0 {
		return &Violation{
			RuleID:   "mandatory_tags_present",
			Severity: SeverityMedium,
			Address:  addr,
			Message:  fmt.Sprintf("missing mandatory tags: %s", strings.Join(missing, ", ")),
		}
	}
	return nil
}

func isTaggableAWSResource(resType string) bool {
	switch resType {
	case "aws_vpc", "aws_subnet", "aws_security_group", "aws_db_instance", "aws_rds_cluster", "aws_s3_bucket", "aws_ebs_volume", "aws_instance":
		return true
	default:
		return false
	}
}
