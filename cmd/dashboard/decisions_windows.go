package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"winlock/internal/evidence"
)

type DecisionConfig struct {
	Policy   evidence.DecisionPolicy
	Revision string
}

func decisionConfig(root string) (DecisionConfig, error) {
	p, e := evidence.ReadDecisions(filepath.Join(root, "secrets", "decisions.json"))
	return DecisionConfig{p, fingerprint(p)}, e
}
func (*Admin) DecisionSettings() (DecisionConfig, error) {
	root, e := managedRoot()
	if e != nil {
		return DecisionConfig{}, e
	}
	return decisionConfig(root)
}
func decisionRow(root string, q Request) (row, error) {
	old, e := decisionConfig(root)
	if e != nil {
		return row{}, e
	}
	p := q.Decisions
	if e = p.Validate(); e != nil {
		return row{}, e
	}
	if q.Revision != old.Revision || p.Revision != old.Policy.Revision+1 {
		return row{}, errors.New("decision policy changed. Reload before editing")
	}
	mode := "Paused"
	if p.Enabled {
		mode = "Review only"
	}
	name := fmt.Sprintf("%s · revision %d · %d changes per file or %d failed sign-ins per device in %d min · cooldown %d min · %d excluded paths", mode, p.Revision, p.FileThreshold, p.FailureThreshold, p.Window, p.Cooldown, len(p.Exclude))
	if len(p.Exclude) > 0 {
		name += "\n" + strings.Join(p.Exclude, "\n")
	}
	return row{Name: name, Identity: fingerprint([]any{old, p}), Actions: []string{"Save decisions"}}, nil
}
func saveDecisions(root string, p evidence.DecisionPolicy) (string, error) {
	if e := p.Validate(); e != nil {
		return "", e
	}
	if e := writeSetting(root, "decisions.json", p); e != nil {
		return "", e
	}
	got, e := decisionConfig(root)
	if e != nil || got.Revision != fingerprint(p) {
		return "", errors.New("saved decision policy could not be verified")
	}
	return "Decision settings verified. The service applies them on its next sample.", nil
}
