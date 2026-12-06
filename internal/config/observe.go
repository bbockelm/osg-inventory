package config

import (
	"net/url"
	"strings"
	"time"
)

// Observation sources, as OBSERVE_SOURCES names them.
const (
	// ObserveSourceCE is the HTCondor-CE central collector: the CEs registered with OSG.
	ObserveSourceCE = "ce"
	// ObserveSourceOSPool is the OSPool central manager: access points (schedds) and the
	// execute-point census.
	ObserveSourceOSPool = "ospool"
	// ObserveSourcePelican is the Pelican/OSDF director: origins and caches.
	ObserveSourcePelican = "pelican"
)

// Defaults of the observation sources.
const (
	DefaultObserveCECollector     = "collector1.opensciencegrid.org:9619,collector2.opensciencegrid.org:9619"
	DefaultObserveOSPoolCollector = "cm-1.ospool.osg-htc.org:9618,cm-2.ospool.osg-htc.org:9618"
	DefaultObservePelicanDirector = "https://osdf-director.osg-htc.org"
)

// ObserveConfig is set unless OBSERVE_SOURCES is "none": the worker records the versions that
// external OSG services advertise about themselves. A source whose address is empty is off.
type ObserveConfig struct {
	Interval time.Duration
	// Retention bounds how long census polls and observations no longer seen are kept.
	Retention time.Duration
	// CECollector and OSPoolCollector are HTCondor collector addresses, comma-separated
	// host[:port] lists whose entries are tried as one highly available collector.
	CECollector     string
	OSPoolCollector string
	// PelicanDirectors are director base URLs (https, no trailing slash).
	PelicanDirectors []string
}

func loadObserve(getenv Getenv) (*ObserveConfig, error) {
	sources := strings.ToLower(strings.TrimSpace(orDefault(opt(getenv, "OBSERVE_SOURCES"), "ce,ospool,pelican")))
	if sources == "none" {
		return nil, nil
	}
	enabled := map[string]bool{}
	for _, s := range strings.Split(sources, ",") {
		s = strings.TrimSpace(s)
		switch s {
		case "":
		case ObserveSourceCE, ObserveSourceOSPool, ObserveSourcePelican:
			enabled[s] = true
		default:
			return nil, errorf("OBSERVE_SOURCES: unknown source \"%s\" (use ce, ospool, pelican or none)", s)
		}
	}
	if len(enabled) == 0 {
		return nil, nil
	}
	c := &ObserveConfig{}
	var err error
	if c.Interval, err = durationVar(getenv, "OBSERVE_INTERVAL", "1h"); err != nil {
		return nil, err
	}
	if c.Retention, err = durationVar(getenv, "OBSERVE_RETENTION", "30d"); err != nil {
		return nil, err
	}
	if enabled[ObserveSourceCE] {
		c.CECollector = strings.TrimSpace(orDefault(opt(getenv, "OBSERVE_CE_COLLECTOR"), DefaultObserveCECollector))
	}
	if enabled[ObserveSourceOSPool] {
		c.OSPoolCollector = strings.TrimSpace(orDefault(opt(getenv, "OBSERVE_OSPOOL_COLLECTOR"), DefaultObserveOSPoolCollector))
	}
	if enabled[ObserveSourcePelican] {
		for _, d := range strings.Split(orDefault(opt(getenv, "OBSERVE_PELICAN_DIRECTORS"), DefaultObservePelicanDirector), ",") {
			d = strings.TrimRight(strings.TrimSpace(d), "/")
			if d == "" {
				continue
			}
			u, perr := url.Parse(d)
			if perr != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return nil, errorf("OBSERVE_PELICAN_DIRECTORS: \"%s\" is not an https URL without credentials or query", d)
			}
			c.PelicanDirectors = append(c.PelicanDirectors, d)
		}
	}
	return c, nil
}
