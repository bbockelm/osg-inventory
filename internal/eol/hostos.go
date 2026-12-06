package eol

import (
	"regexp"
	"strings"
	"time"
)

// HostOSStatus is the end-of-life status of an external host's operating system.
type HostOSStatus struct {
	// Input is the string evaluated.
	Input string `json:"input"`
	// Product and Cycle name the endoflife.date product and release; empty when not found.
	Product string `json:"product,omitzero"`
	Cycle   string `json:"cycle,omitzero"`
	EOLDate string `json:"eolDate,omitzero"`
	// Status is supported, approaching, eol or unknown.
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// hostOSNames maps the letters of an OS string, lowercased without spaces ("AlmaLinux9" gives
// "almalinux", "Red Hat Enterprise Linux 8.10" gives "redhatenterpriselinux"), to products.
// HTCondor's OpSysAndVer uses AlmaLinux, CentOS, RedHat, Rocky, SL, Fedora, Debian, Ubuntu,
// AmazonLinux, openSUSE and SLES.
var hostOSNames = map[string]string{
	"almalinux": "almalinux", "alma": "almalinux",
	"redhat": "rhel", "rhel": "rhel", "redhatenterpriselinux": "rhel", "redhatenterpriselinuxserver": "rhel",
	"centos": "centos", "centoslinux": "centos", "centosstream": "centos-stream",
	"rocky": "rocky-linux", "rockylinux": "rocky-linux",
	"sl": "scientific-linux", "scientificlinux": "scientific-linux",
	"oraclelinux": "oracle-linux", "oraclelinuxserver": "oracle-linux", "ol": "oracle-linux",
	"fedora": "fedora", "fedoralinux": "fedora",
	"debian": "debian", "debiangnulinux": "debian",
	"ubuntu": "ubuntu", "ubuntulinux": "ubuntu",
	"amazonlinux": "amazon-linux", "amzn": "amazon-linux",
	"opensuse": "opensuse", "opensuseleap": "opensuse",
	"sles": "sles", "suselinuxenterpriseserver": "sles",
	"alpine": "alpine-linux", "alpinelinux": "alpine-linux",
}

var hostOSPattern = regexp.MustCompile(`^([a-z/ ._-]*?)[ _-]*v?(\d+(?:\.\d+)*)`)

// HostOS evaluates an operating system string as an external host reports it: HTCondor's
// OpSysAndVer ("AlmaLinux9", "CentOS7", "RedHat8", "Ubuntu22") or a longer name
// ("Rocky Linux 9.4", "Ubuntu 22.04.4 LTS"). A major-only Ubuntu version is taken as that
// year's LTS release (HTCondor reports 22.04 as Ubuntu22), and the reason says so. Anything
// it cannot place is unknown.
func (c *Catalog) HostOS(s string, now time.Time) HostOSStatus {
	out := HostOSStatus{Input: s, Status: StatusUnknown}
	m := hostOSPattern.FindStringSubmatch(strings.ToLower(strings.TrimSpace(s)))
	if m == nil {
		out.Reason = "No version in the OS string."
		return out
	}
	letters := strings.NewReplacer(" ", "", "-", "", "_", "", ".", "", "/", "").Replace(m[1])
	version := m[2]
	name, ok := hostOSNames[letters]
	if !ok {
		if p := c.Product(letters); p != nil && p.Category == "os" {
			name = p.Name
		} else {
			out.Reason = "No endoflife.date lifecycle for the OS name " + m[1] + "."
			return out
		}
	}
	p := c.Product(name)
	if p == nil {
		out.Reason = "endoflife.date catalogue has no " + name + " (not fetched yet?)."
		return out
	}
	out.Product = p.Name
	assumed := ""
	if p.Name == "ubuntu" && !strings.Contains(version, ".") {
		lts := ""
		for _, r := range p.Releases {
			if r.IsLTS && strings.HasPrefix(r.Name, version+".") {
				lts = r.Name
				break
			}
		}
		if lts == "" {
			out.Reason = "Ubuntu " + version + " has no LTS release to assume; the minor version is needed."
			return out
		}
		assumed = " (Ubuntu " + version + " taken as the LTS release " + lts + ")"
		version = lts
	}
	r := Cycle(p, version)
	if r == nil {
		out.Reason = "No " + p.Label + " release cycle matches " + version + "."
		return out
	}
	out.Cycle = r.Name
	out.Status, out.EOLDate = releaseStatus(r, now)
	out.Reason = p.Label + " " + r.Name + " " + statusPhrase(out.Status, out.EOLDate) + assumed + "."
	return out
}
