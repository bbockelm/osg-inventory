// Package gitsync keeps a local checkout of the GitOps repository on the tip of one branch:
// clone it when missing, otherwise fetch, hard-reset to the remote branch and remove every file
// git does not track (local edits never survive a sync).
package gitsync

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-git/go-billy/v5/osfs"
	"github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/cache"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/storer"
	"github.com/go-git/go-git/v5/plumbing/transport"
	gitssh "github.com/go-git/go-git/v5/plumbing/transport/ssh"
	"github.com/go-git/go-git/v5/storage/filesystem"
	"github.com/go-git/go-git/v5/storage/filesystem/dotgit"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Options says what to sync where.
type Options struct {
	URL    string
	Branch string
	// Dir is the checkout directory; its parent is created when missing.
	Dir string
	// SSHKeyPath is a private key (a deploy key) used for ssh URLs; empty uses the ssh agent.
	SSHKeyPath string
	// KnownHostsPath is the known_hosts file; empty means ~/.ssh/known_hosts. Unknown hosts are
	// added on first contact; a host whose key changed is refused.
	KnownHostsPath string
	// StrictHostKeys, with KnownHostsPath, refuses hosts the file does not list instead of
	// recording them and never writes it (a pinned, possibly read-only file). It applies to every
	// ssh URL, with a key or through the ssh agent.
	StrictHostKeys bool
	// Depth limits clone and fetch to that many commits of history; 0 fetches all of it.
	Depth int
}

// HeadCommit returns the commit HEAD points at in the checkout at dir (a repository or a linked
// worktree). It only reads, and reads only HEAD and refs: the repository's config is not parsed,
// so settings go-git does not understand (negative refspecs, ...) do not matter.
func HeadCommit(dir string) (string, error) {
	gitDir, commonDir, err := gitDirs(dir)
	if err != nil {
		return "", fmt.Errorf("open repository %s: %w", dir, err)
	}
	fsys := osfs.New(gitDir)
	if commonDir != "" {
		fsys = dotgit.NewRepositoryFilesystem(fsys, osfs.New(commonDir))
	}
	st := filesystem.NewStorage(fsys, cache.NewObjectLRUDefault())
	ref, err := storer.ResolveReference(st, plumbing.HEAD)
	if err != nil {
		return "", fmt.Errorf("resolve HEAD of %s: %w", dir, err)
	}
	return ref.Hash().String(), nil
}

// CommitTime returns the committer time of commit hash in the checkout at dir, reading the
// object store as HeadCommit does (the config is not parsed).
func CommitTime(dir, hash string) (time.Time, error) {
	gitDir, commonDir, err := gitDirs(dir)
	if err != nil {
		return time.Time{}, fmt.Errorf("open repository %s: %w", dir, err)
	}
	fsys := osfs.New(gitDir)
	if commonDir != "" {
		fsys = dotgit.NewRepositoryFilesystem(fsys, osfs.New(commonDir))
	}
	c, err := object.GetCommit(filesystem.NewStorage(fsys, cache.NewObjectLRUDefault()), plumbing.NewHash(hash))
	if err != nil {
		return time.Time{}, fmt.Errorf("read commit %s in %s: %w", hash, dir, err)
	}
	return c.Committer.When, nil
}

// gitDirs finds the git directory of a checkout and, for a linked worktree, the common
// directory of its repository.
func gitDirs(dir string) (gitDir, commonDir string, err error) {
	dotGit := filepath.Join(dir, ".git")
	st, err := os.Stat(dotGit)
	if err != nil {
		return "", "", err
	}
	if st.IsDir() {
		return dotGit, "", nil
	}
	b, err := os.ReadFile(dotGit) // #nosec G304 -- inside the operator's checkout
	if err != nil {
		return "", "", err
	}
	line := strings.TrimSpace(string(b))
	if !strings.HasPrefix(line, "gitdir:") {
		return "", "", fmt.Errorf("%s: not a gitdir file", dotGit)
	}
	gitDir = strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(dir, gitDir)
	}
	if c, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil { // #nosec G304 G703 -- inside the checkout's git directory
		commonDir = strings.TrimSpace(string(c))
		if !filepath.IsAbs(commonDir) {
			commonDir = filepath.Join(gitDir, commonDir)
		}
	}
	return gitDir, commonDir, nil
}

// Sync clones or updates the checkout and returns the commit it is on.
func Sync(ctx context.Context, o Options) (string, error) {
	auth, err := authFor(o)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(o.Dir, ".git")); err != nil {
		if err := clone(ctx, o, auth); err != nil {
			return "", err
		}
	} else if err := update(ctx, o, auth); err != nil {
		return "", err
	}
	return HeadCommit(o.Dir)
}

func clone(ctx context.Context, o Options, auth transport.AuthMethod) error {
	abs, err := filepath.Abs(o.Dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(abs), err)
	}
	_, err = git.PlainCloneContext(ctx, o.Dir, false, &git.CloneOptions{
		URL:           o.URL,
		Auth:          auth,
		ReferenceName: plumbing.NewBranchReferenceName(o.Branch),
		SingleBranch:  true,
		Tags:          git.NoTags,
		Depth:         o.Depth,
	})
	if err != nil {
		// Leave no half-made checkout behind: the next sync would take it for a clone.
		_ = os.RemoveAll(o.Dir) // #nosec G703 -- the operator's work directory
		return fmt.Errorf("clone %s (branch %s): %w", o.URL, o.Branch, err)
	}
	return nil
}

func update(ctx context.Context, o Options, auth transport.AuthMethod) error {
	repo, err := git.PlainOpen(o.Dir)
	if err != nil {
		return fmt.Errorf("open repository %s: %w", o.Dir, err)
	}
	remoteRef := plumbing.NewRemoteReferenceName("origin", o.Branch)
	spec := gitconfig.RefSpec(fmt.Sprintf("+%s:%s", plumbing.NewBranchReferenceName(o.Branch), remoteRef))
	err = repo.FetchContext(ctx, &git.FetchOptions{
		RemoteName: "origin",
		RemoteURL:  o.URL,
		RefSpecs:   []gitconfig.RefSpec{spec},
		Auth:       auth,
		Tags:       git.NoTags,
		Force:      true,
		Depth:      o.Depth,
	})
	if err != nil && !errors.Is(err, git.NoErrAlreadyUpToDate) {
		return fmt.Errorf("fetch %s (branch %s): %w", o.URL, o.Branch, err)
	}
	ref, err := repo.Reference(remoteRef, true)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", remoteRef, err)
	}
	wt, err := repo.Worktree()
	if err != nil {
		return err
	}
	if err := wt.Reset(&git.ResetOptions{Commit: ref.Hash(), Mode: git.HardReset}); err != nil {
		return fmt.Errorf("reset to %s: %w", remoteRef, err)
	}
	return clean(repo, o.Dir)
}

// clean removes every file and directory of the worktree that is not in the index, ignored
// files included (git clean -fdx).
func clean(repo *git.Repository, dir string) error {
	idx, err := repo.Storer.Index()
	if err != nil {
		return fmt.Errorf("read index: %w", err)
	}
	tracked := map[string]bool{}
	trackedDirs := map[string]bool{}
	for _, e := range idx.Entries {
		tracked[e.Name] = true
		for d := filepath.ToSlash(filepath.Dir(e.Name)); d != "." && d != "/"; d = filepath.ToSlash(filepath.Dir(d)) {
			trackedDirs[d] = true
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil || rel == "." {
			return err
		}
		if rel == ".git" {
			return filepath.SkipDir
		}
		if d.IsDir() {
			if trackedDirs[rel] {
				return nil
			}
			if err := root.RemoveAll(rel); err != nil {
				return err
			}
			return filepath.SkipDir
		}
		if !tracked[rel] {
			return root.Remove(rel)
		}
		return nil
	})
}

func authFor(o Options) (transport.AuthMethod, error) {
	ep, err := transport.NewEndpoint(o.URL)
	if err != nil {
		return nil, fmt.Errorf("repository URL: %w", err)
	}
	strict := o.StrictHostKeys && o.KnownHostsPath != ""
	if ep.Protocol != "ssh" || (o.SSHKeyPath == "" && !strict) {
		return nil, nil
	}
	user := ep.User
	if user == "" {
		user = "git"
	}
	if strict {
		return strictAuth(o, ep, user)
	}
	keys, err := gitssh.NewPublicKeysFromFile(user, o.SSHKeyPath, "")
	if err != nil {
		return nil, fmt.Errorf("ssh key %s: %w", o.SSHKeyPath, err)
	}
	khPath := o.KnownHostsPath
	if khPath == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("known_hosts: %w", err)
		}
		khPath = filepath.Join(home, ".ssh", "known_hosts")
	}
	keys.HostKeyCallback = acceptNewHostKey(khPath)
	return keys, nil
}

// strictAuth checks host keys against the pinned known_hosts file only, with or without a key
// (without one, the ssh agent, as go-git does by default). The host key algorithms offered are
// those of the keys the file lists for the host, so any one of the host's key types is enough.
func strictAuth(o Options, ep *transport.Endpoint, user string) (transport.AuthMethod, error) {
	db, err := gitssh.NewKnownHostsDb(o.KnownHostsPath)
	if err != nil {
		return nil, fmt.Errorf("known_hosts: %w", err)
	}
	port := ep.Port
	if port == 0 {
		port = 22
	}
	algorithms := db.HostKeyAlgorithms(net.JoinHostPort(ep.Host, strconv.Itoa(port)))
	if o.SSHKeyPath == "" {
		agent, err := gitssh.NewSSHAgentAuth(user)
		if err != nil {
			return nil, fmt.Errorf("ssh agent: %w", err)
		}
		agent.HostKeyCallback, agent.HostKeyAlgorithms = db.HostKeyCallback(), algorithms
		return agent, nil
	}
	keys, err := gitssh.NewPublicKeysFromFile(user, o.SSHKeyPath, "")
	if err != nil {
		return nil, fmt.Errorf("ssh key %s: %w", o.SSHKeyPath, err)
	}
	keys.HostKeyCallback, keys.HostKeyAlgorithms = db.HostKeyCallback(), algorithms
	return keys, nil
}

var knownHostsMu sync.Mutex

// acceptNewHostKey checks host keys against a known_hosts file, recording the key of a host the
// file does not list yet (ssh's StrictHostKeyChecking=accept-new).
func acceptNewHostKey(path string) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		knownHostsMu.Lock()
		defer knownHostsMu.Unlock()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("known_hosts: %w", err)
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600) // #nosec G304 -- operator-provided path
		if err != nil {
			return fmt.Errorf("known_hosts: %w", err)
		}
		_ = f.Close()
		check, err := knownhosts.New(path)
		if err != nil {
			return fmt.Errorf("known_hosts: %w", err)
		}
		err = check(hostname, remote, key)
		var ke *knownhosts.KeyError
		if !errors.As(err, &ke) || len(ke.Want) > 0 {
			return err
		}
		line := knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key)
		af, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- operator-provided path
		if err != nil {
			return fmt.Errorf("known_hosts: %w", err)
		}
		_, werr := af.WriteString(strings.TrimRight(line, "\n") + "\n")
		if cerr := af.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return fmt.Errorf("known_hosts: %w", werr)
		}
		return nil
	}
}

// OriginURL returns the URL of the "origin" remote of the checkout at dir, read from the
// repository's config file (without parsing the rest of it); "" when there is none.
func OriginURL(dir string) (string, error) {
	gitDir, commonDir, err := gitDirs(dir)
	if err != nil {
		return "", fmt.Errorf("open repository %s: %w", dir, err)
	}
	if commonDir != "" {
		gitDir = commonDir
	}
	b, err := os.ReadFile(filepath.Join(gitDir, "config")) // #nosec G304 -- inside the operator's checkout
	if err != nil {
		return "", fmt.Errorf("read config of %s: %w", dir, err)
	}
	inOrigin := false
	for line := range strings.SplitSeq(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inOrigin = strings.EqualFold(strings.Join(strings.Fields(line), " "), `[remote "origin"]`)
			continue
		}
		if k, v, ok := strings.Cut(line, "="); inOrigin && ok && strings.EqualFold(strings.TrimSpace(k), "url") {
			return strings.TrimSpace(v), nil
		}
	}
	return "", nil
}

// RemoteDefaultBranch returns the branch refs/remotes/origin/HEAD points at in the checkout at
// dir (what `git clone` recorded as the remote's default branch); "" when it is not recorded.
func RemoteDefaultBranch(dir string) (string, error) {
	gitDir, commonDir, err := gitDirs(dir)
	if err != nil {
		return "", fmt.Errorf("open repository %s: %w", dir, err)
	}
	if commonDir != "" {
		gitDir = commonDir
	}
	b, err := os.ReadFile(filepath.Join(gitDir, "refs", "remotes", "origin", "HEAD")) // #nosec G304 -- inside the operator's checkout
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read origin/HEAD of %s: %w", dir, err)
	}
	return strings.TrimPrefix(strings.TrimSpace(string(b)), "ref: refs/remotes/origin/"), nil
}
