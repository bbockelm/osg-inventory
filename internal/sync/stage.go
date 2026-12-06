package sync

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// graft is an include ready to apply: the FromPath directory of the included checkout at Dir,
// placed at ToPath.
type graft struct {
	dir, fromPath, toPath string
}

// stageCheckout prepares the tree a repository with includes is rendered from: a copy of the
// checkout at src (without .git; symlinks kept as links) at dst, replacing what was there, with
// each graft's directory copied to its toPath, replacing what the checkout has there, as a Flux
// GitRepository's include does. The checkout itself is not modified.
func stageCheckout(src, dst string, grafts []graft) error {
	if err := os.RemoveAll(dst); err != nil {
		return fmt.Errorf("clear %s: %w", dst, err)
	}
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return fmt.Errorf("create %s: %w", dst, err)
	}
	from, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer func() { _ = from.Close() }()
	to, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer func() { _ = to.Close() }()
	if err := copyTree(from, ".", to, ".", true); err != nil {
		return fmt.Errorf("copy %s: %w", src, err)
	}
	for _, g := range grafts {
		if err := applyGraft(to, g); err != nil {
			return err
		}
	}
	return nil
}

func applyGraft(to *os.Root, g graft) error {
	toPath := path.Clean(strings.TrimLeft(g.toPath, "/"))
	fromPath := path.Clean(strings.TrimLeft(g.fromPath, "/"))
	if toPath == "." || toPath == ".." || strings.HasPrefix(toPath, "../") ||
		fromPath == ".." || strings.HasPrefix(fromPath, "../") {
		return fmt.Errorf("include %s -> %s: path outside the repository", g.fromPath, g.toPath)
	}
	from, err := os.OpenRoot(g.dir)
	if err != nil {
		return err
	}
	defer func() { _ = from.Close() }()
	st, err := from.Stat(fromPath)
	if err != nil {
		return fmt.Errorf("include %s: %w", g.fromPath, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("include %s: not a directory", g.fromPath)
	}
	if err := to.RemoveAll(toPath); err != nil {
		return fmt.Errorf("include into %s: %w", toPath, err)
	}
	if err := to.MkdirAll(toPath, 0o750); err != nil {
		return fmt.Errorf("include into %s: %w", toPath, err)
	}
	// Included content is copied without its symlinks: they would point into the other
	// repository's tree.
	if err := copyTree(from, fromPath, to, toPath, false); err != nil {
		return fmt.Errorf("include %s into %s: %w", g.fromPath, toPath, err)
	}
	return nil
}

// copyTree copies the directory srcDir of from to dstDir of to (which exists), skipping .git
// and, unless keepLinks, symlinks.
func copyTree(from *os.Root, srcDir string, to *os.Root, dstDir string, keepLinks bool) error {
	return fs.WalkDir(from.FS(), srcDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.Name() == ".git" {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		target := path.Join(dstDir, filepath.ToSlash(rel))
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			if !keepLinks {
				return nil
			}
			link, err := from.Readlink(p)
			if err != nil {
				return err
			}
			return to.Symlink(link, target)
		case d.IsDir():
			return to.Mkdir(target, 0o750)
		case d.Type().IsRegular():
			return copyFile(from, p, to, target)
		}
		return nil
	})
}

func copyFile(from *os.Root, src string, to *os.Root, dst string) (err error) {
	in, err := from.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := to.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := out.Close(); err == nil {
			err = cerr
		}
	}()
	_, err = io.Copy(out, in)
	return err
}

// errNoStaging is returned for a repository with includes when the sync has nowhere to stage it.
var errNoStaging = errors.New("includes need a staging directory")
