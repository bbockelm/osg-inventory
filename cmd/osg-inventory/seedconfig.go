package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/djw8605/osg-inventory/internal/gitsync"
	"github.com/djw8605/osg-inventory/internal/render"
)

// runSeedConfig prints a starting inventory.yaml for a GitOps checkout, or, with --repo, for
// several checkouts in the multi-repository form.
func runSeedConfig(_ context.Context, args []string, stdout, stderr io.Writer) error {
	repoURL := render.DefaultRepoURL
	repoPath := ""
	var repos []string
	branches := map[string]string{}
	keyDir := ""
	bad := func(format string, a ...any) error {
		_, _ = fmt.Fprintf(stderr, "seed-config: "+format+"\n", a...)
		return errBadArgs
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "--") {
			if i+1 >= len(args) {
				return bad("%s needs a value", arg)
			}
			i++
			value := args[i] // #nosec G602 -- i < len(args): checked above
			switch arg {
			case "--repo-url":
				repoURL = value
			case "--repo":
				repos = append(repos, value)
			case "--branch":
				name, branch, ok := strings.Cut(value, "=")
				if !ok || name == "" || branch == "" {
					return bad("--branch takes NAME=BRANCH, not %q", value)
				}
				branches[name] = branch
			case "--ssh-key-dir":
				keyDir = value
			default:
				return bad("unknown option %s", arg)
			}
			continue
		}
		if repoPath != "" {
			return bad("unexpected argument %q", arg)
		}
		repoPath = arg
	}
	if len(repos) > 0 {
		if repoPath != "" {
			_, _ = fmt.Fprintln(stderr, "seed-config: give either a checkout or --repo, not both")
			return errBadArgs
		}
		seeds, err := seedRepos(repos, branches, keyDir)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "seed-config: "+err.Error())
			return errBadArgs
		}
		text, warnings, err := render.SeedReposConfig(seeds, render.DefaultClusters)
		if err != nil {
			return err
		}
		for _, w := range warnings {
			_, _ = fmt.Fprintln(stderr, "seed-config: warning: "+w)
		}
		_, err = io.WriteString(stdout, text)
		return err
	}
	if repoPath == "" {
		return errUsage
	}
	text, err := render.SeedConfig(repoPath, repoURL, render.DefaultClusters)
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, text)
	return err
}

var (
	seedNameRe = regexp.MustCompile(`^[a-z0-9-]+$`)
	scpURLRe   = regexp.MustCompile(`^([^@/:]+@)?([^/:]+):([^/].*)$`)
)

// seedRepos reads --repo NAME=PATH[=URL] values. Without a URL the checkout's origin is used
// (scp-style spellings written as ssh://); without --branch, the branch origin/HEAD names, or
// master. With a key directory, each repository's sshKeyPath is DIR/NAME/identity.
func seedRepos(specs []string, branches map[string]string, keyDir string) ([]render.SeedRepo, error) {
	var out []render.SeedRepo
	seen := map[string]bool{}
	for _, spec := range specs {
		name, rest, ok := strings.Cut(spec, "=")
		if !ok || !seedNameRe.MatchString(name) || rest == "" {
			return nil, fmt.Errorf("--repo takes NAME=PATH[=URL] with a name of lowercase letters, digits and dashes, not %q", spec)
		}
		dir, url, ok := splitPathURL(rest)
		if !ok {
			return nil, fmt.Errorf("--repo %s: no directory %q (give NAME=PATH[=URL])", name, rest)
		}
		r := render.SeedRepo{Name: name, Path: dir}
		if seen[r.Name] {
			return nil, fmt.Errorf("repository %s is given twice", r.Name)
		}
		seen[r.Name] = true
		if url != "" {
			r.URL = url
		} else {
			u, err := gitsync.OriginURL(r.Path)
			if err != nil {
				return nil, err
			}
			if u == "" {
				return nil, fmt.Errorf("%s has no origin remote: give the URL as --repo %s=%s=URL", r.Path, r.Name, r.Path)
			}
			r.URL = sshURL(u)
		}
		r.Branch = branches[r.Name]
		if r.Branch == "" {
			// A directory that is not a checkout has no default branch: master is written.
			r.Branch, _ = gitsync.RemoteDefaultBranch(r.Path)
		}
		if keyDir != "" {
			r.SSHKeyPath = path.Join(keyDir, r.Name, "identity")
		}
		out = append(out, r)
	}
	return out, nil
}

// splitPathURL splits PATH[=URL]: the path is the longest prefix ending before an "=" (or the
// whole value) that is a directory, so a path or a URL may contain "=" too.
func splitPathURL(v string) (dir, url string, ok bool) {
	if isDir(v) {
		return v, "", true
	}
	for i := len(v) - 1; i > 0; i-- {
		if v[i] == '=' && isDir(v[:i]) {
			return v[:i], v[i+1:], true
		}
	}
	return "", "", false
}

func isDir(p string) bool {
	st, err := os.Stat(p) // #nosec G703 -- a path the operator gave on the command line
	return err == nil && st.IsDir()
}

// sshURL writes an scp-style URL (git@github.com:org/repo.git) as ssh://git@github.com/org/repo.git.
func sshURL(u string) string {
	if strings.Contains(u, "://") {
		return u
	}
	if m := scpURLRe.FindStringSubmatch(u); m != nil {
		return "ssh://" + m[1] + m[2] + "/" + m[3]
	}
	return u
}
