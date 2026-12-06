package main

import (
	"context"
	"fmt"
	"io"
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
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--repo-url" && i+1 < len(args):
			repoURL = args[i+1]
			i++
		case args[i] == "--repo" && i+1 < len(args):
			repos = append(repos, args[i+1])
			i++
		case args[i] == "--branch" && i+1 < len(args):
			name, branch, ok := strings.Cut(args[i+1], "=")
			if !ok || branch == "" {
				_, _ = fmt.Fprintf(stderr, "seed-config: --branch takes NAME=BRANCH, not %q\n", args[i+1])
				return errBadArgs
			}
			branches[name] = branch
			i++
		case args[i] == "--ssh-key-dir" && i+1 < len(args):
			keyDir = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--"):
		case repoPath == "":
			repoPath = args[i]
		}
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
		text, err := render.SeedReposConfig(seeds, render.DefaultClusters)
		if err != nil {
			return err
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
		parts := strings.SplitN(spec, "=", 3)
		if len(parts) < 2 || !seedNameRe.MatchString(parts[0]) || parts[1] == "" {
			return nil, fmt.Errorf("--repo takes NAME=PATH[=URL] with a name of lowercase letters, digits and dashes, not %q", spec)
		}
		r := render.SeedRepo{Name: parts[0], Path: parts[1]}
		if seen[r.Name] {
			return nil, fmt.Errorf("repository %s is given twice", r.Name)
		}
		seen[r.Name] = true
		if len(parts) == 3 && parts[2] != "" {
			r.URL = parts[2]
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
			b, err := gitsync.RemoteDefaultBranch(r.Path)
			if err != nil {
				return nil, err
			}
			r.Branch = b
		}
		if keyDir != "" {
			r.SSHKeyPath = path.Join(keyDir, r.Name, "identity")
		}
		out = append(out, r)
	}
	return out, nil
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
