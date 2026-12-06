package eol

import (
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// EvaluateExternal evaluates an external endpoint (see internal/external): the operating system
// its service reports (an HTCondor OpSysAndVer such as AlmaLinux9, through HostOS) and each
// version it advertises, against the upstream product's cycle (HTCondor, Pelican and XRootD have
// no endoflife.date lifecycle and stay unknown). The evaluations carry the service as container.
// An endpoint without an observation has nothing to evaluate.
func (c *Catalog) EvaluateExternal(ep *model.EndpointView, now time.Time) []model.EOLEvaluation {
	o := ep.Detail.Observed
	if o == nil {
		return nil
	}
	var scanID int64
	if ep.CurrentScanID != nil {
		scanID = *ep.CurrentScanID
	}
	var out []model.EOLEvaluation
	add := func(e model.EOLEvaluation) {
		e.EndpointID, e.ScanID, e.Container = ep.ID, scanID, o.Service
		out = append(out, e)
	}
	label := ""
	if o.OS != nil && *o.OS != "" {
		h := c.HostOS(*o.OS, now)
		ev := model.EOLEvaluation{Kind: KindOS, Name: *o.OS, Status: h.Status, Basis: BasisDistro, Reason: h.Reason,
			Product: ptr(h.Product), Cycle: ptr(h.Cycle), Version: ptr(h.Cycle)}
		if h.Product != "" && h.Cycle != "" {
			label = h.Product + " " + h.Cycle
			ev.Distro = ptr(label)
		}
		if h.EOLDate != "" {
			ev.EOLDate = ptr(h.EOLDate)
		}
		add(ev)
	}
	for _, comp := range ep.Components {
		ev := model.EOLEvaluation{Kind: KindComponent, Name: comp.Name, Version: comp.Version, Status: StatusUnknown, Distro: ptr(label)}
		add(c.upstream(ev, comp, BasisUpstream, "Version the service advertises: ", now))
	}
	return out
}
