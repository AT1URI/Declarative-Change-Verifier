package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/AT1URI/declarative-change-verifier/apps/verifier/internal/plan"
	"github.com/AT1URI/declarative-change-verifier/apps/verifier/internal/policy"
	"github.com/AT1URI/declarative-change-verifier/apps/verifier/internal/report"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	subcmd := os.Args[1]
	args := os.Args[2:]

	switch subcmd {
	case "verify":
		os.Exit(runVerify(args))
	case "drift":
		os.Exit(runDrift(args))
	default:
		usage()
		os.Exit(1)
	}
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	planPath := fs.String("plan", "", "path to OpenTofu/Terraform show -json file")
	maxDeletes := fs.Int("max-deletes", 0, "maximum permitted delete actions")
	maxReplaces := fs.Int("max-replaces", 2, "maximum permitted replace actions")
	tagsRaw := fs.String("required-tags", "Project,Environment", "comma-separated mandatory resource tags")
	format := fs.String("format", "text", "output format: text, json, markdown")

	if err := fs.Parse(args); err != nil || *planPath == "" {
		fmt.Fprintln(os.Stderr, "error: -plan <path> is required")
		return 1
	}

	p, err := plan.Load(*planPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	opts := policy.Options{
		MaxDeletes:   *maxDeletes,
		MaxReplaces:  *maxReplaces,
		RequiredTags: splitTags(*tagsRaw),
	}
	ev := policy.Evaluate(p, opts)
	out, err := report.Render(ev, *format)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Print(out)
	if !ev.Passed {
		return 2
	}
	return 0
}

func runDrift(args []string) int {
	fs := flag.NewFlagSet("drift", flag.ContinueOnError)
	planPath := fs.String("plan", "", "path to OpenTofu/Terraform refresh plan JSON")
	format := fs.String("format", "text", "output format: text, json, markdown")

	if err := fs.Parse(args); err != nil || *planPath == "" {
		fmt.Fprintln(os.Stderr, "error: -plan <path> is required")
		return 1
	}

	p, err := plan.Load(*planPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	ev := policy.DetectDrift(p)
	out, err := report.Render(ev, *format)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Print(out)
	if !ev.Passed {
		return 2
	}
	return 0
}

func splitTags(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var tags []string
	for _, part := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(part); t != "" {
			tags = append(tags, t)
		}
	}
	return tags
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: dcv <verify|drift> -plan <plan.json> [-format text|json|markdown] [-max-deletes N] [-max-replaces N] [-required-tags Project,Environment]")
}
