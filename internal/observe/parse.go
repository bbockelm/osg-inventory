package observe

import (
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/djw8605/osg-inventory/internal/model"
)

// attr is a string attribute of ad, or "" when it is missing or not a string.
func attr(ad *classad.ClassAd, name string) string {
	s, ok := ad.EvaluateAttrString(name)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

// boolAttr is a boolean attribute of ad as "true"/"false", or "" when it is missing.
func boolAttr(ad *classad.ClassAd, name string) string {
	b, ok := ad.EvaluateAttrBool(name)
	if !ok {
		return ""
	}
	return strconv.FormatBool(b)
}

// numAttr is a numeric attribute of ad rounded to an integer, or 0. Startds advertise some
// counts (TotalCpus) as reals.
func numAttr(ad *classad.ClassAd, name string) int {
	n, ok := ad.EvaluateAttrNumber(name)
	if !ok || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0
	}
	return int(math.Round(n))
}

var condorVersionRe = regexp.MustCompile(`\$CondorVersion:\s*(\S+)`)

// condorVersion extracts the version from a CondorVersion string
// ("$CondorVersion: 25.15.16 2026-11-26 BuildID: ... $" is 25.15.16); a value without the
// $CondorVersion: prefix is returned trimmed.
func condorVersion(s string) string {
	if m := condorVersionRe.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return strings.TrimSpace(s)
}

var condorPlatformRe = regexp.MustCompile(`\$CondorPlatform:\s*(\S+)`)

// condorPlatform splits a CondorPlatform string into architecture and operating system:
// "$CondorPlatform: x86_64_AlmaLinux9 $" is x86_64 and AlmaLinux9, the older
// "X86_64-CentOS_7.9" is X86_64 and CentOS_7.9. Unrecognized values give "", "".
func condorPlatform(s string) (arch, opsys string) {
	p := strings.TrimSpace(s)
	if m := condorPlatformRe.FindStringSubmatch(s); m != nil {
		p = m[1]
	}
	if p == "" {
		return "", ""
	}
	if a, o, ok := strings.Cut(p, "-"); ok {
		return a, o
	}
	i := strings.LastIndex(p, "_")
	if i <= 0 || i == len(p)-1 {
		return "", ""
	}
	return p[:i], p[i+1:]
}

// sinfulPort is the port of an HTCondor sinful string ("<1.2.3.4:9618?sock=...>"), or 0.
func sinfulPort(s string) int {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "<")
	s = strings.TrimSuffix(s, ">")
	s, _, _ = strings.Cut(s, "?")
	_, port, err := net.SplitHostPort(s)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return 0
	}
	return n
}

// hostPort splits "host[:port]", lowercasing the host; port is def when absent or invalid.
func hostPort(s string, def int) (string, int) {
	s = strings.TrimSpace(s)
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return strings.ToLower(s), def
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return strings.ToLower(host), def
	}
	return strings.ToLower(host), n
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// software lists the name/version pairs whose version is known, in order.
func software(pairs ...string) []model.AdvertisedSoftware {
	out := []model.AdvertisedSoftware{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			out = append(out, model.AdvertisedSoftware{Name: pairs[i], Version: pairs[i+1]})
		}
	}
	return out
}

// attrs builds an attribute map from key/value pairs, leaving out empty values.
func attrs(pairs ...string) map[string]string {
	out := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			out[pairs[i]] = pairs[i+1]
		}
	}
	return out
}
