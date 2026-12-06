package main

import (
	"context"
	"io"
	"strings"

	"github.com/djw8605/osg-inventory/internal/render"
)

// runSeedConfig prints a starting inventory.yaml for a GitOps checkout.
func runSeedConfig(_ context.Context, args []string, stdout, _ io.Writer) error {
	repoURL := render.DefaultRepoURL
	repoPath := ""
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--repo-url" && i+1 < len(args):
			repoURL = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--"):
		case repoPath == "":
			repoPath = args[i]
		}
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
