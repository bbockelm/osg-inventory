package scan

import (
	"reflect"
	"testing"

	"github.com/djw8605/osg-inventory/internal/model"
)

// syftRHEL is a syft-json document shaped like syft 1.57.2's output for a UBI 8 image with an
// EPEL package (metadata trimmed to the fields that matter, plus a binary package whose
// metadata has another shape).
const syftRHEL = `{
  "descriptor": {"name": "syft", "version": "1.57.2"},
  "distro": {"prettyName": "Red Hat Enterprise Linux 8.10 (Ootpa)", "name": "Red Hat Enterprise Linux", "id": "rhel",
    "idLike": ["fedora"], "version": "8.10 (Ootpa)", "versionID": "8.10"},
  "artifacts": [
    {"name": "openssl", "version": "1:1.1.1k-14.el8_6", "type": "rpm", "locations": [{"path": "/var/lib/rpm/Packages"}],
     "purl": "pkg:rpm/redhat/openssl@1.1.1k-14.el8_6?arch=x86_64&distro=rhel-8.10&epoch=1",
     "metadataType": "rpm-db-entry", "metadata": {"name": "openssl", "version": "1.1.1k", "epoch": 1, "release": "14.el8_6",
       "vendor": "Red Hat, Inc.", "modularityLabel": "", "files": [{"path": "/usr/bin/openssl"}]}},
    {"name": "nodejs", "version": "1:18.20.8-1.module+el8.10.0+23091+f8fc3a53", "type": "rpm", "locations": [],
     "metadataType": "rpm-db-entry", "metadata": {"vendor": "Red Hat, Inc.", "modularityLabel": "nodejs:18:8100020250506132245:489197e6"}},
    {"name": "supervisor", "version": "4.2.0-1.el8", "type": "rpm", "locations": [],
     "metadataType": "rpm-db-entry", "metadata": {"vendor": "Fedora Project", "modularityLabel": ""}},
    {"name": "adduser", "version": "3.152", "type": "deb", "locations": [],
     "metadataType": "dpkg-db-entry", "metadata": {"package": "adduser", "maintainer": "Debian Adduser Developers <adduser@packages.debian.org>"}},
    {"name": "Simple Launcher", "version": "1.1.0.14", "type": "binary", "locations": [],
     "metadataType": "pe-binary", "metadata": {"VersionResources": [{"key": "CompanyName", "value": "x"}]}},
    {"name": "npm", "version": "10.8.2", "type": "npm", "locations": []}
  ]
}`

func TestCompactSyftOSFacts(t *testing.T) {
	s, err := CompactSyft([]byte(syftRHEL))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Packages) != 6 {
		t.Fatalf("packages = %+v", s.Packages)
	}
	want := &model.OSFacts{
		Distro: &model.OSRelease{ID: "rhel", VersionID: "8.10", Name: "Red Hat Enterprise Linux", PrettyName: "Red Hat Enterprise Linux 8.10 (Ootpa)", IDLike: []string{"fedora"}},
		Packages: []model.OSPackage{
			{Name: "openssl", Version: "1:1.1.1k-14.el8_6", Type: "rpm", Vendor: "Red Hat, Inc."},
			{Name: "nodejs", Version: "1:18.20.8-1.module+el8.10.0+23091+f8fc3a53", Type: "rpm", Vendor: "Red Hat, Inc.", Module: "nodejs:18:8100020250506132245:489197e6"},
			{Name: "supervisor", Version: "4.2.0-1.el8", Type: "rpm", Vendor: "Fedora Project"},
			{Name: "adduser", Version: "3.152", Type: "deb", Maintainer: "Debian Adduser Developers <adduser@packages.debian.org>"},
		},
	}
	if !reflect.DeepEqual(s.OS, want) {
		t.Errorf("OS = %+v\nwant %+v", s.OS, want)
	}
}

func TestCompactSyftWithoutDistro(t *testing.T) {
	s, err := CompactSyft([]byte(`{"descriptor":{"version":"1.57.2"},"artifacts":[{"name":"traefik","version":"v2.10.7","type":"go-module"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.OS == nil || s.OS.Distro != nil || len(s.OS.Packages) != 0 {
		t.Errorf("OS = %+v", s.OS)
	}
}
