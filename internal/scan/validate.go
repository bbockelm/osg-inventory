package scan

import (
	"fmt"
	"strings"

	"github.com/djw8605/osg-inventory/internal/jscompat"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/ordjson"
)

// ValidationError is a model result that cannot be used. The conversation feeds one back to
// the model for a correction.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

var (
	roles = map[string]bool{"server": true, "framework": true, "runtime": true, "application": true, "proxy": true, "sidecar": true}
	confs = map[string]bool{"high": true, "medium": true, "low": true}
)

// ValidateScanOutput checks and normalises a submitted result: names lowercased and trimmed,
// unknown roles become "application" (with low confidence), unknown containers become the
// primary one, empty versions become null.
func ValidateScanOutput(raw any, containers []string, primary string) (model.ScanOutput, error) {
	r, ok := ordjson.Obj(raw)
	if !ok {
		return model.ScanOutput{}, invalid("result is not an object")
	}
	summary, ok := ordjson.Str(r.Get("summary"))
	if !ok || jscompat.Trim(summary) == "" {
		return model.ScanOutput{}, invalid("result.summary is missing")
	}
	var list []any
	if v := r.Get("components"); v != nil {
		if list, ok = ordjson.Arr(v); !ok {
			return model.ScanOutput{}, invalid("result.components is not a list")
		}
	}
	known := map[string]bool{}
	for _, c := range containers {
		known[c] = true
	}
	out := model.ScanOutput{Summary: jscompat.Trim(summary), Components: []model.Component{}}
	for i, item := range list {
		c, ok := ordjson.Obj(item)
		if !ok {
			return model.ScanOutput{}, invalid("components[%d] is not an object", i)
		}
		name, ok := ordjson.Str(c.Get("name"))
		if !ok || jscompat.Trim(name) == "" {
			return model.ScanOutput{}, invalid("components[%d].name is missing", i)
		}
		comp := model.Component{
			Name:        strings.ToLower(jscompat.Trim(name)),
			DisplayName: jscompat.Trim(name),
			Role:        model.RoleApplication,
			Container:   primary,
			Confidence:  model.ConfidenceLow,
		}
		display := c.Get("display_name")
		if display == nil {
			display = c.Get("displayName")
		}
		if d, ok := ordjson.Str(display); ok && jscompat.Trim(d) != "" {
			comp.DisplayName = jscompat.Trim(d)
		}
		if v := c.Get("version"); v != nil {
			if s := jscompat.Trim(ordjson.String(v)); s != "" {
				comp.Version = &s
			}
		}
		role, _ := ordjson.Str(c.Get("role"))
		if roles[role] {
			comp.Role = model.Role(role)
			if conf, _ := ordjson.Str(c.Get("confidence")); confs[conf] {
				comp.Confidence = model.Confidence(conf)
			}
		}
		if ctr, ok := ordjson.Str(c.Get("container")); ok && known[ctr] {
			comp.Container = ctr
		}
		if ev, ok := ordjson.Str(c.Get("evidence")); ok {
			comp.Evidence = jscompat.Trim(ev)
		}
		out.Components = append(out.Components, comp)
	}
	return out, nil
}

// ApplyHallucinationCheck downgrades to low confidence, and flags as unverified, every version
// that appears nowhere in the evidence the model saw (with or without a leading "v").
func ApplyHallucinationCheck(out model.ScanOutput, corpus string) model.ScanOutput {
	lc := strings.ToLower(corpus)
	res := model.ScanOutput{Summary: out.Summary, Components: make([]model.Component, len(out.Components))}
	for i, c := range out.Components {
		res.Components[i] = c
		if c.Version == nil {
			continue
		}
		v := strings.ToLower(*c.Version)
		found := false
		for _, x := range []string{v, strings.TrimPrefix(v, "v")} {
			if x != "" && strings.Contains(lc, x) {
				found = true
			}
		}
		if !found {
			res.Components[i].Confidence = model.ConfidenceLow
			res.Components[i].Unverified = true
		}
	}
	return res
}
