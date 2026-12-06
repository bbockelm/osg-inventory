package scan

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func readFile(t *testing.T, f *OciImageFs, p string, limit int) *string {
	t.Helper()
	s, found, err := f.ReadFile(p, limit)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", p, err)
	}
	if !found {
		return nil
	}
	return &s
}

func eqPtr(got *string, want string) bool { return got != nil && *got == want }

func TestOciImageFsLayers(t *testing.T) {
	dir := makeOciLayout(t, [][]layerFile{
		{{"/etc/", ""}, {"/etc/a", "one"}, {"/etc/b", "b"}, {"/opt/x/y", "y"}, {"/opt/keep", "k"}},
		{{"/etc/a", "two"}, {"/etc/.wh.b", ""}, {"/opt/x/.wh..wh..opq", ""}, {"/opt/x/z", "z"}},
	}, false)
	f, err := OpenOciImageFs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, f, "/etc/a", 65536); !eqPtr(got, "two") {
		t.Errorf("/etc/a = %v", got)
	}
	for _, p := range []string{"/etc/b", "/opt/x/y", "/nope"} {
		if got := readFile(t, f, p, 65536); got != nil {
			t.Errorf("%s = %q, want missing", p, *got)
		}
	}
	if got := readFile(t, f, "/opt/x/z", 65536); !eqPtr(got, "z") {
		t.Errorf("/opt/x/z = %v", got)
	}
	for p, want := range map[string][]string{"/opt/x": {"z"}, "/opt": {"keep", "x/"}, "/etc": {"a"}, "/": {"etc/", "opt/"}} {
		if got := f.ListDir(p); !slices.Equal(got, want) {
			t.Errorf("ListDir(%s) = %v, want %v", p, got, want)
		}
	}
	if got := readFile(t, f, "/etc/a", 1); !eqPtr(got, "t…[truncated]") {
		t.Errorf("capped = %v", got)
	}
}

func TestOciImageFsBinary(t *testing.T) {
	bin := "\x00\x01ELF\x00\x00garbage\x00pelican version v7.10.2 build abc\x00\x02zz\x00go1.23.4\x00"
	f, err := OpenOciImageFs(makeOciLayout(t, [][]layerFile{{{"/usr/bin/pelican", bin}}}, false))
	if err != nil {
		t.Fatal(err)
	}
	out := *readFile(t, f, "/usr/bin/pelican", 65536)
	if !strings.HasPrefix(out, fmt.Sprintf("(binary file, %d bytes", len(bin))) ||
		!strings.Contains(out, "pelican version v7.10.2 build abc") || !strings.Contains(out, "go1.23.4") || strings.Contains(out, "\x00") {
		t.Errorf("binary summary = %q", out)
	}
}

func TestOciImageFsPlainLayersAndListCap(t *testing.T) {
	var many []layerFile
	for i := range 250 {
		many = append(many, layerFile{fmt.Sprintf("/many/f%03d", i), "x"})
	}
	f, err := OpenOciImageFs(makeOciLayout(t, [][]layerFile{many}, true))
	if err != nil {
		t.Fatal(err)
	}
	ls := f.ListDir("/many")
	if len(ls) != 201 || ls[200] != "…[truncated]" {
		t.Errorf("ListDir = %d entries, last %q", len(ls), ls[len(ls)-1])
	}
	if got := readFile(t, f, "many/f001", 65536); !eqPtr(got, "x") {
		t.Errorf("relative path = %v", got)
	}
}
