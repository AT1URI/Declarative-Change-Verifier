package plan

import (
	"encoding/json"
	"fmt"
	"os"
)

// Plan models the relevant subset of `tofu show -json <tfplan>` / `terraform show -json <tfplan>`.
type Plan struct {
	FormatVersion    string           `json:"format_version"`
	TerraformVersion string           `json:"terraform_version"`
	ResourceChanges  []ResourceChange `json:"resource_changes"`
}

type ResourceChange struct {
	Address      string `json:"address"`
	ModuleAddr   string `json:"module_address,omitempty"`
	Mode         string `json:"mode"`
	Type         string `json:"type"`
	Name         string `json:"name"`
	ProviderName string `json:"provider_name"`
	Change       Change `json:"change"`
}

type Change struct {
	Actions      []string       `json:"actions"`
	Before       map[string]any `json:"before"`
	After        map[string]any `json:"after"`
	AfterUnknown map[string]any `json:"after_unknown"`
}

type ActionKind string

const (
	ActionNoOp    ActionKind = "no-op"
	ActionCreate  ActionKind = "create"
	ActionUpdate  ActionKind = "update"
	ActionDelete  ActionKind = "delete"
	ActionReplace ActionKind = "replace"
	ActionRead    ActionKind = "read"
)

func (c Change) Kind() ActionKind {
	switch len(c.Actions) {
	case 0:
		return ActionNoOp
	case 1:
		switch c.Actions[0] {
		case "create":
			return ActionCreate
		case "update":
			return ActionUpdate
		case "delete":
			return ActionDelete
		case "read":
			return ActionRead
		default:
			return ActionNoOp
		}
	case 2:
		if (c.Actions[0] == "delete" && c.Actions[1] == "create") ||
			(c.Actions[0] == "create" && c.Actions[1] == "delete") {
			return ActionReplace
		}
	}
	return ActionNoOp
}

func Load(path string) (Plan, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Plan{}, fmt.Errorf("read plan %q: %w", path, err)
	}
	var p Plan
	if err := json.Unmarshal(raw, &p); err != nil {
		return Plan{}, fmt.Errorf("decode plan json %q: %w", path, err)
	}
	return p, nil
}
