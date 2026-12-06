package scan

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/djw8605/osg-inventory/internal/jscompat"
	"github.com/djw8605/osg-inventory/internal/ordjson"
)

const (
	truncMark       = "…[truncated]"
	binaryScanBytes = 8 * 1024 * 1024
	listCap         = 200
	binarySniff     = 8192
	versionStrCap   = 40
)

var (
	versionish    = regexp.MustCompile(`\d+\.\d+`)
	printableRuns = regexp.MustCompile(`[\x20-\x7e]{4,200}`)
)

// versionStrings returns printable runs of a binary that look like they carry a version.
func versionStrings(buf []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range printableRuns.FindAll(buf, -1) {
		if len(out) >= versionStrCap {
			break
		}
		s := strings.TrimSpace(string(m))
		if versionish.MatchString(s) && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

type entryKind int

const (
	kindFile entryKind = iota
	kindDir
	kindSymlink
	kindOther
)

type fsEntry struct {
	kind     entryKind
	linkname string
}

type layerIndex struct {
	blob      string
	mediaType string
	entries   map[string]fsEntry
	whiteouts map[string]bool
	opaque    map[string]bool
}

// OciImageFs reads files of an image from an OCI image layout without unpacking it: layers are
// indexed once, and a file is read by streaming the one layer that provides it.
type OciImageFs struct {
	layers []*layerIndex
}

// norm turns a path into the form layer entries use: no leading or trailing slash, "" for /.
func norm(p string) string {
	n := strings.Trim(path.Clean("/"+p), "/")
	if n == "." {
		return ""
	}
	return n
}

func parentOf(p string) string {
	d := path.Dir(p)
	if d == "." || d == "/" {
		return ""
	}
	return d
}

// parentsOf lists the ancestors of p, nearest first, ending with "" (the root).
func parentsOf(p string) []string {
	var out []string
	for cur := path.Dir(p); cur != "." && cur != "/" && cur != ""; cur = path.Dir(cur) {
		out = append(out, cur)
	}
	return append(out, "")
}

type ociDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Platform  *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	} `json:"platform"`
}

type ociManifest struct {
	Manifests []ociDescriptor `json:"manifests"`
	Layers    []ociDescriptor `json:"layers"`
}

func readJSONFile(file string, v any) error {
	b, err := os.ReadFile(file) //nolint:gosec // a path inside the layout the scan pulled
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// OpenOciImageFs indexes the layers of the (first, or linux/amd64) image in an OCI layout.
func OpenOciImageFs(dir string) (*OciImageFs, error) {
	blobPath := func(digest string) string {
		return filepath.Join(append([]string{dir, "blobs"}, strings.Split(digest, ":")...)...)
	}
	var index ociManifest
	if err := readJSONFile(filepath.Join(dir, "index.json"), &index); err != nil {
		return nil, fmt.Errorf("read image layout: %w", err)
	}
	if len(index.Manifests) == 0 {
		return nil, errors.New("read image layout: index.json lists no manifests")
	}
	var m ociManifest
	if err := readJSONFile(blobPath(index.Manifests[0].Digest), &m); err != nil {
		return nil, fmt.Errorf("read image manifest: %w", err)
	}
	// A nested index: take the linux/amd64 (or else the first) manifest.
	for m.Manifests != nil {
		if len(m.Manifests) == 0 {
			return nil, errors.New("read image manifest: empty image index")
		}
		pick := m.Manifests[0]
		for _, d := range m.Manifests {
			if d.Platform != nil && d.Platform.OS == "linux" && d.Platform.Architecture == "amd64" {
				pick = d
				break
			}
		}
		m = ociManifest{}
		if err := readJSONFile(blobPath(pick.Digest), &m); err != nil {
			return nil, fmt.Errorf("read image manifest: %w", err)
		}
	}
	f := &OciImageFs{}
	for _, l := range m.Layers {
		idx := &layerIndex{
			blob: blobPath(l.Digest), mediaType: l.MediaType,
			entries: map[string]fsEntry{}, whiteouts: map[string]bool{}, opaque: map[string]bool{},
		}
		err := walkLayer(idx.blob, idx.mediaType, func(h *tar.Header, _ io.Reader) (bool, error) {
			indexEntry(idx, h)
			return false, nil
		})
		if err != nil {
			return nil, fmt.Errorf("index layer %s: %w", l.Digest, err)
		}
		f.layers = append(f.layers, idx)
	}
	return f, nil
}

func indexEntry(idx *layerIndex, h *tar.Header) {
	name := norm(h.Name)
	if name == "" {
		return
	}
	base := path.Base(name)
	parent := parentOf(name)
	switch {
	case base == ".wh..wh..opq":
		idx.opaque[parent] = true
	case strings.HasPrefix(base, ".wh."):
		if parent == "" {
			idx.whiteouts[base[4:]] = true
		} else {
			idx.whiteouts[parent+"/"+base[4:]] = true
		}
	default:
		e := fsEntry{kind: kindOther, linkname: h.Linkname}
		switch h.Typeflag {
		case tar.TypeDir:
			e.kind = kindDir
		case tar.TypeSymlink:
			e.kind = kindSymlink
		case tar.TypeReg, tar.TypeRegA, tar.TypeLink: //nolint:staticcheck // old tars use TypeRegA
			e.kind = kindFile
		}
		idx.entries[name] = e
	}
	for _, p := range parentsOf(name) {
		if _, ok := idx.entries[p]; p != "" && !ok {
			idx.entries[p] = fsEntry{kind: kindDir}
		}
	}
}

// walkLayer streams the tar entries of a layer blob (gzip, zstd or plain); fn returns true to
// stop early.
func walkLayer(blob, mediaType string, fn func(h *tar.Header, r io.Reader) (bool, error)) error {
	f, err := os.Open(blob) //nolint:gosec // a blob inside the layout the scan pulled
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	br := bufio.NewReader(f)
	head, _ := br.Peek(4)
	var r io.Reader = br
	switch {
	case strings.Contains(mediaType, "zstd") || bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		zr, err := zstd.NewReader(br)
		if err != nil {
			return err
		}
		defer zr.Close()
		r = zr
	case strings.Contains(mediaType, "gzip") || bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer func() { _ = gz.Close() }()
		r = gz
	}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		stop, err := fn(h, tr)
		if err != nil || stop {
			return err
		}
	}
}

// locate returns the index of the layer that provides p, or -1 when it is absent or deleted.
func (f *OciImageFs) locate(p string) int {
	var ancestors []string
	for _, a := range parentsOf(p) {
		if a != "" {
			ancestors = append(ancestors, a)
		}
	}
	for i := len(f.layers) - 1; i >= 0; i-- {
		l := f.layers[i]
		if _, ok := l.entries[p]; ok {
			return i
		}
		if l.whiteouts[p] || slices.ContainsFunc(ancestors, func(a string) bool { return l.whiteouts[a] }) {
			return -1
		}
		if l.opaque[""] || slices.ContainsFunc(ancestors, func(a string) bool { return l.opaque[a] }) {
			return -1
		}
	}
	return -1
}

// ReadFile returns a text file's content (capped at maxBytes, with a truncation mark), a
// summary with version-like strings for a binary file, "symlink -> target" for a symlink, and
// found=false for a directory or a missing file.
func (f *OciImageFs) ReadFile(p string, maxBytes int) (content string, found bool, err error) {
	target := norm(p)
	i := f.locate(target)
	if i < 0 {
		return "", false, nil
	}
	layer := f.layers[i]
	e := layer.entries[target]
	switch e.kind {
	case kindDir:
		return "", false, nil
	case kindSymlink:
		link := e.linkname
		if link == "" {
			link = "?"
		}
		return "symlink -> " + link, true, nil
	}
	err = walkLayer(layer.blob, layer.mediaType, func(h *tar.Header, r io.Reader) (bool, error) {
		if norm(h.Name) != target {
			return false, nil
		}
		content, found, err = readEntry(h, r, maxBytes)
		return true, err
	})
	return content, found, err
}

func readEntry(h *tar.Header, r io.Reader, maxBytes int) (string, bool, error) {
	br := bufio.NewReaderSize(r, binarySniff)
	sniff, err := br.Peek(binarySniff)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		return "", false, err
	}
	binary := bytes.IndexByte(sniff, 0) >= 0
	limit := maxBytes
	if binary {
		limit = binaryScanBytes
	}
	buf, err := io.ReadAll(io.LimitReader(br, int64(limit)+1))
	if err != nil {
		return "", false, err
	}
	if binary {
		size := h.Size
		strs := versionStrings(buf)
		s := "(binary file, " + strconv.FormatInt(size, 10) + " bytes; "
		if len(strs) > 0 {
			s += "version-like strings:)\n" + strings.Join(strs, "\n")
		} else {
			s += "no version-like strings found)"
		}
		if ordjson.UTF16Len(s) > maxBytes {
			s = ordjson.UTF16Prefix(s, maxBytes) + truncMark
		}
		return s, true, nil
	}
	if len(buf) > maxBytes {
		return strings.ToValidUTF8(string(buf[:maxBytes]), "�") + truncMark, true, nil
	}
	return strings.ToValidUTF8(string(buf), "�"), true, nil
}

// ListDir lists a directory of the merged image filesystem, sorted, directories ending in "/",
// capped at 200 entries (then a truncation mark).
func (f *OciImageFs) ListDir(p string) []string {
	dir := norm(p)
	found := map[string]bool{} // name -> is a directory
	hidden := map[string]bool{}
	var dirAncestors []string
	if dir != "" {
		dirAncestors = append(dirAncestors, dir)
		for _, a := range parentsOf(dir) {
			if a != "" {
				dirAncestors = append(dirAncestors, a)
			}
		}
	}
	for i := len(f.layers) - 1; i >= 0; i-- {
		l := f.layers[i]
		for name, e := range l.entries {
			if parentOf(name) != dir {
				continue
			}
			base := path.Base(name)
			if _, ok := found[base]; ok || hidden[base] {
				continue
			}
			found[base] = e.kind == kindDir
		}
		for w := range l.whiteouts {
			if parentOf(w) == dir {
				hidden[path.Base(w)] = true
			}
		}
		if l.opaque[dir] || slices.ContainsFunc(dirAncestors, func(a string) bool { return l.whiteouts[a] || (a != dir && l.opaque[a]) }) {
			break
		}
	}
	names := make([]string, 0, len(found))
	for n, isDir := range found {
		if isDir {
			n += "/"
		}
		names = append(names, n)
	}
	slices.SortFunc(names, jscompat.Compare)
	if len(names) > listCap {
		return append(names[:listCap], truncMark)
	}
	return names
}
