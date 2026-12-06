package gitsync

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	gitssh "github.com/go-git/go-git/v5/plumbing/transport/ssh"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// runGit runs the git command line to build test repositories, never signing commits and ignoring
// the user's configuration.
func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...) // #nosec G204 -- test helper running git
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=commit.gpgsign", "GIT_CONFIG_VALUE_0=false",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, p, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSyncClonesFollowsAndResets(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	tmp := t.TempDir()
	bare := filepath.Join(tmp, "origin.git")
	work := filepath.Join(tmp, "work")
	runGit(t, tmp, "init", "-q", "--bare", "-b", "master", bare)
	runGit(t, tmp, "clone", "-q", bare, work)
	runGit(t, work, "checkout", "-q", "-b", "master")
	writeFile(t, filepath.Join(work, "a.txt"), "one\n")
	writeFile(t, filepath.Join(work, "keep", "b.txt"), "b\n")
	writeFile(t, filepath.Join(work, ".gitignore"), "*.log\n")
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-q", "-m", "one")
	runGit(t, work, "push", "-q", "origin", "master")

	ctx := context.Background()
	dir := filepath.Join(tmp, "nested", "mirror")
	first, err := Sync(ctx, Options{URL: bare, Branch: "master", Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if want := runGit(t, work, "rev-parse", "HEAD"); first != want {
		t.Fatalf("first sync at %s, want %s", first, want)
	}
	if head, err := HeadCommit(dir); err != nil || head != first {
		t.Fatalf("HeadCommit = %s, %v", head, err)
	}

	writeFile(t, filepath.Join(work, "a.txt"), "two\n")
	runGit(t, work, "commit", "-q", "-am", "two")
	runGit(t, work, "push", "-q", "origin", "master")

	writeFile(t, filepath.Join(dir, "a.txt"), "local edit\n")
	writeFile(t, filepath.Join(dir, "junk.txt"), "junk\n")
	writeFile(t, filepath.Join(dir, "debug.log"), "ignored\n")
	writeFile(t, filepath.Join(dir, "newdir", "x.txt"), "x\n")
	writeFile(t, filepath.Join(dir, "keep", "extra.txt"), "x\n")
	second, err := Sync(ctx, Options{URL: bare, Branch: "master", Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if want := runGit(t, work, "rev-parse", "HEAD"); second != want || second == first {
		t.Fatalf("second sync at %s, want %s (first %s)", second, want, first)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(b) != "two\n" { // #nosec G304 -- test temp file
		t.Errorf("a.txt = %q", b)
	}
	for _, gone := range []string{"junk.txt", "debug.log", "newdir", "keep/extra.txt"} {
		if _, err := os.Stat(filepath.Join(dir, gone)); err == nil {
			t.Errorf("%s survived the sync", gone)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "keep", "b.txt")); err != nil {
		t.Errorf("tracked file removed: %v", err)
	}
}

func TestHeadCommitIgnoresConfig(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	runGit(t, dir, "init", "-q", "-b", "main")
	writeFile(t, filepath.Join(dir, "a"), "a\n")
	runGit(t, dir, "add", "a")
	runGit(t, dir, "commit", "-q", "-m", "a")
	// A negative refspec, which go-git's config parser rejects.
	runGit(t, dir, "config", "--add", "remote.origin.fetch", "^refs/heads/skip")
	want := runGit(t, dir, "rev-parse", "HEAD")
	if got, err := HeadCommit(dir); err != nil || got != want {
		t.Errorf("HeadCommit = %s, %v; want %s", got, err, want)
	}
	wt := filepath.Join(t.TempDir(), "wt")
	runGit(t, dir, "worktree", "add", "-q", "-b", "other", wt)
	if got, err := HeadCommit(wt); err != nil || got != want {
		t.Errorf("HeadCommit(worktree) = %s, %v; want %s", got, err, want)
	}
	if _, err := HeadCommit(t.TempDir()); err == nil {
		t.Error("HeadCommit of a non-repository succeeded")
	}
}

func TestAcceptNewHostKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh", "known_hosts")
	cb := acceptNewHostKey(path)
	newKey := func() ssh.PublicKey {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	addr := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 22}
	k1, k2 := newKey(), newKey()
	if err := cb("github.com:22", addr, k1); err != nil {
		t.Fatalf("first contact refused: %v", err)
	}
	if err := cb("github.com:22", addr, k1); err != nil {
		t.Fatalf("known key refused: %v", err)
	}
	if err := cb("github.com:22", addr, k2); err == nil {
		t.Fatal("changed host key accepted")
	}
	if err := cb("example.org:2222", addr, k2); err != nil {
		t.Fatalf("second host refused: %v", err)
	}
	b, _ := os.ReadFile(path) // #nosec G304 -- test temp file
	if lines := strings.Count(string(b), "\n"); lines != 2 {
		t.Errorf("known_hosts has %d lines:\n%s", lines, b)
	}
}

func TestAuthFor(t *testing.T) {
	if a, err := authFor(Options{URL: "https://github.com/x/y.git", SSHKeyPath: "/nonexistent"}); err != nil || a != nil {
		t.Errorf("https: %v %v", a, err)
	}
	if _, err := authFor(Options{URL: "ssh://git@github.com/x/y.git", SSHKeyPath: "/nonexistent"}); err == nil {
		t.Error("missing key accepted")
	}
}

func TestStrictHostKeys(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "id")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	hostKey := signer.PublicKey()
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(knownhosts.Line([]string{"github.com"}, hostKey)+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	auth, err := authFor(Options{URL: "ssh://git@github.com/x/y.git", SSHKeyPath: keyPath, KnownHostsPath: kh, StrictHostKeys: true})
	if err != nil {
		t.Fatal(err)
	}
	cb := auth.(*gitssh.PublicKeys).HostKeyCallback
	addr := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 22}
	if err := cb("github.com:22", addr, hostKey); err != nil {
		t.Errorf("pinned key refused: %v", err)
	}
	if err := cb("example.org:22", addr, hostKey); err == nil {
		t.Error("unknown host accepted")
	}
	b, _ := os.ReadFile(kh) // #nosec G304 -- test temp file
	if strings.Count(string(b), "\n") != 1 {
		t.Errorf("known_hosts was written:\n%s", b)
	}
}

func TestOriginURLAndDefaultBranch(t *testing.T) {
	dir := t.TempDir()
	runGit(t, dir, "init", "-q", "-b", "trunk")
	if u, err := OriginURL(dir); err != nil || u != "" {
		t.Errorf("OriginURL without origin = %q, %v", u, err)
	}
	runGit(t, dir, "remote", "add", "upstream", "https://example.org/u.git")
	runGit(t, dir, "remote", "add", "origin", "git@github.com:example/r.git")
	if u, err := OriginURL(dir); err != nil || u != "git@github.com:example/r.git" {
		t.Errorf("OriginURL = %q, %v", u, err)
	}
	if b, err := RemoteDefaultBranch(dir); err != nil || b != "" {
		t.Errorf("RemoteDefaultBranch without origin/HEAD = %q, %v", b, err)
	}
	runGit(t, dir, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
	if b, err := RemoteDefaultBranch(dir); err != nil || b != "main" {
		t.Errorf("RemoteDefaultBranch = %q, %v", b, err)
	}
}
