package livecheck

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

func rawJSON(v any) json.RawMessage {
	b, err := model.MarshalJSON(v)
	if err != nil {
		return json.RawMessage("null")
	}
	return b
}

// CompareResults says how a check result differs from the stored one (prevJSON) in what the
// change history records: its status and its findings (both derived as of now with the default
// expiry window). It returns nil when neither differs, so that a new certificate serial or a
// reordered DNS answer is not a change, and when the stored result does not parse.
func CompareResults(prevJSON string, cur *model.LiveCheckResult, now time.Time) *db.LiveCheckChange {
	var prev model.LiveCheckResult
	if err := json.Unmarshal([]byte(prevJSON), &prev); err != nil {
		return nil
	}
	before, after := FindingsOf(&prev, now, DefaultExpiringDays), FindingsOf(cur, now, DefaultExpiringDays)
	if prev.Status == cur.Status && slices.Equal(before, after) {
		return nil
	}
	var changes []model.FieldChange
	var parts []string
	if prev.Status != cur.Status {
		changes = append(changes, model.FieldChange{Field: "status", Before: rawJSON(prev.Status), After: rawJSON(cur.Status)})
		parts = append(parts, "status "+prev.Status+" -> "+cur.Status)
	}
	if !slices.Equal(before, after) {
		changes = append(changes, model.FieldChange{Field: "findings", Before: rawJSON(before), After: rawJSON(after)})
		var added, cleared []string
		for _, f := range after {
			if !slices.Contains(before, f) {
				added = append(added, f)
			}
		}
		for _, f := range before {
			if !slices.Contains(after, f) {
				cleared = append(cleared, f)
			}
		}
		if len(added) > 0 {
			parts = append(parts, "new "+strings.Join(added, ", "))
		}
		if len(cleared) > 0 {
			parts = append(parts, "cleared "+strings.Join(cleared, ", "))
		}
	}
	return &db.LiveCheckChange{
		Summary: fmt.Sprintf("live check %s:%d (%s): %s", cur.Host, cur.Port, cur.Probe, strings.Join(parts, "; ")),
		Changes: changes,
	}
}
