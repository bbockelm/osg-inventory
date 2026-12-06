package config

import (
	"reflect"
	"regexp"
	"testing"
	"time"
)

func TestObserveDefaults(t *testing.T) {
	got := load(t, map[string]string{"INVENTORY_CONFIG": "/c.yaml"}).Observe
	want := &ObserveConfig{
		Interval: time.Hour, Retention: 30 * 24 * time.Hour,
		CECollector: DefaultObserveCECollector, OSPoolCollector: DefaultObserveOSPoolCollector,
		PelicanDirectors: []string{DefaultObservePelicanDirector},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Observe = %+v\nwant %+v", got, want)
	}
}

func TestObserveSources(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want *ObserveConfig
	}{
		{"none", map[string]string{"OBSERVE_SOURCES": "None"}, nil},
		{"only commas", map[string]string{"OBSERVE_SOURCES": " , "}, nil},
		{"one source", map[string]string{"OBSERVE_SOURCES": "pelican", "OBSERVE_INTERVAL": "2h", "OBSERVE_RETENTION": "7d",
			"OBSERVE_PELICAN_DIRECTORS": "https://d1.example.org/, https://d2.example.org:8443"},
			&ObserveConfig{Interval: 2 * time.Hour, Retention: 7 * 24 * time.Hour,
				PelicanDirectors: []string{"https://d1.example.org", "https://d2.example.org:8443"}}},
		{"collectors", map[string]string{"OBSERVE_SOURCES": "ce, ospool", "OBSERVE_CE_COLLECTOR": "ce.example.org:9619",
			"OBSERVE_OSPOOL_COLLECTOR": "cm.example.org"},
			&ObserveConfig{Interval: time.Hour, Retention: 30 * 24 * time.Hour,
				CECollector: "ce.example.org:9619", OSPoolCollector: "cm.example.org"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.env["INVENTORY_CONFIG"] = "/c.yaml"
			if got := load(t, c.env).Observe; !reflect.DeepEqual(got, c.want) {
				t.Errorf("Observe = %+v\nwant %+v", got, c.want)
			}
		})
	}
}

func TestObserveErrors(t *testing.T) {
	cases := []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"OBSERVE_SOURCES": "ce,gratia"}, `unknown source "gratia"`},
		{map[string]string{"OBSERVE_INTERVAL": "often"}, `invalid duration "often"`},
		{map[string]string{"OBSERVE_PELICAN_DIRECTORS": "http://d.example.org"}, `not an https URL`},
		{map[string]string{"OBSERVE_PELICAN_DIRECTORS": "https://user@d.example.org"}, `not an https URL`},
	}
	for _, c := range cases {
		c.env["INVENTORY_CONFIG"] = "/c.yaml"
		_, err := LoadWorkerEnv(MapEnv(c.env))
		if err == nil || !regexp.MustCompile(c.want).MatchString(err.Error()) || !IsConfigError(err) {
			t.Errorf("LoadWorkerEnv(%v) error = %v, want config error matching %s", c.env, err, c.want)
		}
	}
}
