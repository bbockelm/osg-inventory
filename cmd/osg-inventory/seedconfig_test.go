package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSSHURL(t *testing.T) {
	for in, want := range map[string]string{
		"git@github.com:CHTC/x.git":    "ssh://git@github.com/CHTC/x.git",
		"ssh://git@github.com/o/r.git": "ssh://git@github.com/o/r.git",
		"https://github.com/o/r.git":   "https://github.com/o/r.git",
		"github.com:o/r":               "ssh://github.com/o/r",
		"/local/path/without/a/remote": "/local/path/without/a/remote",
	} {
		if got := sshURL(in); got != want {
			t.Errorf("sshURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSeedConfigRepos(t *testing.T) {
	fixture := filepath.Join("..", "..", "testdata", "repo")
	var out, errOut bytes.Buffer
	err := runSeedConfig(context.Background(), []string{
		"--repo", "a=" + fixture + "=ssh://git@github.com/example/fixture-repo.git", "--branch", "a=main", "--ssh-key-dir", "/secrets/git",
	}, &out, &errOut)
	if err != nil {
		t.Fatalf("%v: %s", err, errOut.String())
	}
	for _, want := range []string{"repos:\n  - name: a\n", "    branch: main\n", "    sshKeyPath: /secrets/git/a/identity\n", "path: manifests/tiger/osg"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	// A path and a URL with "=" in them.
	eq := filepath.Join(t.TempDir(), "a=b")
	copyTree(t, fixture, eq)
	out.Reset()
	if err := runSeedConfig(context.Background(), []string{"--repo", "x=" + eq + "=https://h/r?x=1"}, &out, &errOut); err != nil {
		t.Fatalf("%v: %s", err, errOut.String())
	}
	if !strings.Contains(out.String(), "url: https://h/r?x=1\n") {
		t.Errorf("output:\n%s", out.String())
	}
	for _, args := range [][]string{
		{"--repo", "a=" + fixture + "=u", "--frobnicate", "x"},
		{"--repo"},
		{fixture, "extra"},
		{"--repo", "A=" + fixture + "=u"},
		{"--repo", "a"},
		{"--repo", "a=" + fixture + "=u", "--repo", "a=" + fixture + "=u"},
		{"--repo", "a=" + fixture + "=u", fixture},
		{"--repo", "a=" + fixture + "=u", "--branch", "a"},
		{"--repo", "a=" + t.TempDir()},
	} {
		errOut.Reset()
		if err := runSeedConfig(context.Background(), args, &out, &errOut); !errors.Is(err, errBadArgs) || errOut.Len() == 0 {
			t.Errorf("%v: err %v, stderr %q", args, err, errOut.String())
		}
	}
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		if d.Type()&fs.ModeSymlink != 0 {
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(link, target) // #nosec G122 -- copying a test fixture
		}
		b, err := os.ReadFile(p) // #nosec G304 G122 -- copying a test fixture
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o600) // #nosec G703 -- test temp file
	})
	if err != nil {
		t.Fatal(err)
	}
}
