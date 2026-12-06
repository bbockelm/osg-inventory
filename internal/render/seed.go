package render

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/djw8605/osg-inventory/internal/jscompat"
	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
)

// DefaultClusters are the cluster directories under manifests/ that hold entry points.
var DefaultClusters = []string{
	"tiger", "nautilus", "river", "tempest", "geddes", "anvil",
	"path-fiu", "path-sdsc", "path-syra", "path-tacc", "path-unl", "path-wisc",
}

// DefaultHelmRepositories are HelmRepositories defined outside tiger-osg-config (in
// CHTC/tiger-cluster-config), as of 2026-11-19.
var DefaultHelmRepositories = []model.HelmRepoConfig{
	{Name: "jupyterhub", URL: "https://jupyterhub.github.io/helm-chart/"},
	{Name: "binderhub-service", URL: "https://2i2c.org/binderhub-service"},
	{Name: "harbor", URL: "https://helm.goharbor.io"},
	{Name: "harbor-osg", URL: "oci://hub.opensciencegrid.org/opensciencegrid"},
	{Name: "harbor-osg-htc", URL: "oci://hub.opensciencegrid.org/osg-htc"},
	{Name: "harbor-pelican", URL: "oci://hub.opensciencegrid.org/pelican_platform"},
	{Name: "harbor-matyasosg", URL: "oci://hub.osg-htc.org/matyasosg"},
	{Name: "harbor-brianhlin", URL: "oci://hub.osg-htc.org/brianhlin"},
	{Name: "slate-stable", URL: "https://slateci.io/slate-catalog-stable/"},
	{Name: "slate-incubator", URL: "https://slateci.io/slate-catalog-incubator/"},
	{Name: "dex-k8s-authenticator", URL: "https://charts.sagikazarmark.dev"},
}

// DefaultRepoURL is the GitOps repository seed-config writes when none is given.
const DefaultRepoURL = "ssh://git@github.com/opensciencegrid/tiger-osg-config.git"

// MapKubeconfigName guesses the cluster a kubeConfig secret points at from its name.
func MapKubeconfigName(secret string) string {
	if strings.HasSuffix(secret, "nautilus-kubeconfig") {
		return "nautilus"
	}
	return strings.TrimSuffix(secret, "-kubeconfig")
}

type seedCandidate struct {
	ep      model.EntryPoint
	real    string
	isLink  bool
	dirName string
}

// SeedEntrypoints proposes one entry point per kustomization directory directly under
// manifests/<cluster>/. Directories that are symlinks to the same place collapse to one,
// preferring the one named like its namespace. Empty kustomizations are listed disabled.
func SeedEntrypoints(repoPath string, clusters []string) ([]model.EntryPoint, error) {
	var out []model.EntryPoint
	for _, cluster := range clusters {
		clusterDir := filepath.Join(repoPath, "manifests", cluster)
		if !fileExists(clusterDir) {
			continue
		}
		candidates, err := seedCandidates(clusterDir, cluster)
		if err != nil {
			return nil, err
		}
		var order []string
		byReal := map[string][]seedCandidate{}
		for _, c := range candidates {
			if _, ok := byReal[c.real]; !ok {
				order = append(order, c.real)
			}
			byReal[c.real] = append(byReal[c.real], c)
		}
		chosen := make([]model.EntryPoint, 0, len(order))
		for _, r := range order {
			chosen = append(chosen, pickCandidate(byReal[r]).ep)
		}
		slices.SortStableFunc(chosen, func(a, b model.EntryPoint) int { return jscompat.LocaleCompare(a.Path, b.Path) })
		out = append(out, chosen...)
	}
	return out, nil
}

func pickCandidate(group []seedCandidate) seedCandidate {
	for _, c := range group {
		if c.dirName == c.ep.Namespace {
			return c
		}
	}
	for _, c := range group {
		if !c.isLink {
			return c
		}
	}
	return group[0]
}

func seedCandidates(clusterDir, cluster string) ([]seedCandidate, error) {
	entries, err := os.ReadDir(clusterDir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", clusterDir, err)
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	slices.SortFunc(names, jscompat.Compare)
	var out []seedCandidate
	for _, name := range names {
		dir := filepath.Join(clusterDir, name)
		kfile := filepath.Join(dir, "kustomization.yaml")
		st, err := os.Stat(dir)
		if !fileExists(kfile) || err != nil || !st.IsDir() {
			continue
		}
		text, err := os.ReadFile(kfile) // #nosec G304 -- a file inside the operator's checkout
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", kfile, err)
		}
		ep := model.EntryPoint{Cluster: cluster, Namespace: name, Path: "manifests/" + cluster + "/" + name, Enabled: true}
		if jscompat.Trim(string(text)) == "" {
			ep.Enabled = false
			ep.Note = "empty kustomization"
		} else if parsed, err := manifest.Parse(text); err != nil {
			ep.Note = "kustomization.yaml does not parse"
		} else if ns, ok := manifest.AsMap(parsed).Get("namespace").(string); ok && ns != "" {
			ep.Namespace = ns
		}
		resolved, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", dir, err)
		}
		lst, err := os.Lstat(dir)
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", dir, err)
		}
		out = append(out, seedCandidate{ep: ep, real: resolved, isLink: lst.Mode()&fs.ModeSymlink != 0, dirName: name})
	}
	return out, nil
}

// walkYAML lists the .yaml/.yml files under dir, skipping dot entries, ATTIC directories and
// symlinks.
func walkYAML(dir string, out []string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") || e.Name() == "ATTIC" {
			continue
		}
		p := filepath.Join(dir, e.Name())
		switch {
		case e.IsDir():
			if out, err = walkYAML(p, out); err != nil {
				return nil, err
			}
		case e.Type().IsRegular() && (strings.HasSuffix(e.Name(), ".yaml") || strings.HasSuffix(e.Name(), ".yml")):
			out = append(out, p)
		}
	}
	return out, nil
}

// SeedKubeconfigs maps every kubeConfig secret the repository's manifests reference to a cluster
// name guessed from the secret name.
func SeedKubeconfigs(repoPath string) (map[string]string, error) {
	files, err := walkYAML(filepath.Join(repoPath, "manifests"), nil)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, f := range files {
		text, err := os.ReadFile(f) // #nosec G304 -- a file inside the operator's checkout
		if err != nil {
			continue
		}
		for _, name := range kubeconfigSecrets(text) {
			out[name] = MapKubeconfigName(name)
		}
	}
	return out, nil
}

// kubeconfigSecrets returns spec.kubeConfig.secretRef.name of each document that parses, up to
// the first one that does not.
func kubeconfigSecrets(text []byte) []string {
	dec := yaml.NewDecoder(bytes.NewReader(text))
	var out []string
	for {
		var doc any
		if err := dec.Decode(&doc); err != nil {
			return out
		}
		m, _ := doc.(map[string]any)
		spec, _ := m["spec"].(map[string]any)
		kc, _ := spec["kubeConfig"].(map[string]any)
		ref, _ := kc["secretRef"].(map[string]any)
		if name, ok := ref["name"].(string); ok && name != "" {
			out = append(out, name)
		}
	}
}

const seedHeader = `# OSG Inventory entry points.
# Generated by ` + "`osg-inventory seed-config`" + `; edit by hand afterwards.
# Each entry point is a Flux root: what Flux applies, on which cluster, into which namespace.
# Flux Kustomizations and HelmReleases found inside an entry point are followed automatically.
`

// SeedConfig writes an inventory.yaml for a checkout of the GitOps repository.
func SeedConfig(repoPath, repoURL string, clusters []string) (string, error) {
	entrypoints, err := SeedEntrypoints(repoPath, clusters)
	if err != nil {
		return "", err
	}
	kubeconfigs, err := SeedKubeconfigs(repoPath)
	if err != nil {
		return "", err
	}
	doc := model.InventoryConfig{
		Repo:             model.RepoConfig{URL: repoURL, Branch: "master"},
		Entrypoints:      entrypoints,
		Kubeconfigs:      kubeconfigs,
		HelmRepositories: DefaultHelmRepositories,
	}
	var b bytes.Buffer
	b.WriteString(seedHeader)
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return "", fmt.Errorf("encode seed config: %w", err)
	}
	if err := enc.Close(); err != nil {
		return "", fmt.Errorf("encode seed config: %w", err)
	}
	return b.String(), nil
}

// fileExists reports whether p exists (following symlinks).
func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// SeedRepo is a checkout seed-config describes as one repository of the multi-repository form.
type SeedRepo struct {
	Name string
	Path string
	URL  string
	// Branch defaults to master.
	Branch string
	// SSHKeyPath is written as the repository's sshKeyPath when set.
	SSHKeyPath string
}

const seedReposHeader = `# OSG Inventory repositories and entry points.
# Generated by ` + "`osg-inventory seed-config --repo ...`" + `; edit by hand afterwards.
# Each entry point is a Flux root: what Flux applies, on which cluster, into which namespace.
# Flux Kustomizations and HelmReleases found inside an entry point are followed automatically
# when they point into the same repository.
`

// SeedReposConfig writes an inventory.yaml in the multi-repository form for several checkouts.
// Each repository's entry points are, in order of preference: the manifests/<cluster>/<dir>
// kustomizations of the known clusters (as SeedEntrypoints), the Flux bootstrap roots
// clusters/<name> (namespace flux-system; the cluster is the known cluster named <name> or
// ending in -<name>), or the kustomizations directly under manifests/ (or one level down),
// except base, on clusters[0]. kubeConfig secrets are looked up in the whole checkout, and the
// includes of the repository's own Flux GitRepositories are carried over, fetched over HTTPS.
// The warnings name includes that could not be carried over.
func SeedReposConfig(repos []SeedRepo, clusters []string) (string, []string, error) {
	var warnings []string
	doc := struct {
		Repos            []model.RepoSpec       `yaml:"repos"`
		HelmRepositories []model.HelmRepoConfig `yaml:"helmRepositories"`
	}{HelmRepositories: DefaultHelmRepositories}
	for _, r := range repos {
		eps, err := seedRepoEntrypoints(r.Path, clusters)
		if err != nil {
			return "", nil, err
		}
		kc, err := seedKubeconfigsUnder(r.Path, "")
		if err != nil {
			return "", nil, err
		}
		includes, warns, err := SeedIncludes(r.Path, r.URL)
		if err != nil {
			return "", nil, err
		}
		for _, w := range warns {
			warnings = append(warnings, r.Name+": "+w)
		}
		branch := r.Branch
		if branch == "" {
			branch = "master"
		}
		doc.Repos = append(doc.Repos, model.RepoSpec{
			Name: r.Name, URL: r.URL, Branch: branch, SSHKeyPath: r.SSHKeyPath,
			Entrypoints: eps, Kubeconfigs: kc, Includes: includes,
		})
	}
	var b bytes.Buffer
	b.WriteString(seedReposHeader)
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return "", nil, fmt.Errorf("encode seed config: %w", err)
	}
	if err := enc.Close(); err != nil {
		return "", nil, fmt.Errorf("encode seed config: %w", err)
	}
	return b.String(), warnings, nil
}

func seedRepoEntrypoints(repoPath string, clusters []string) ([]model.EntryPoint, error) {
	eps, err := SeedEntrypoints(repoPath, clusters)
	if err != nil || len(eps) > 0 {
		return eps, err
	}
	if eps, err = seedFluxClusters(repoPath, clusters); err != nil || len(eps) > 0 {
		return eps, err
	}
	def := "default"
	if len(clusters) > 0 {
		def = clusters[0]
	}
	return seedTopManifests(repoPath, def)
}

// seedFluxClusters proposes clusters/<name> of a Flux bootstrap layout.
func seedFluxClusters(repoPath string, clusters []string) ([]model.EntryPoint, error) {
	dir := filepath.Join(repoPath, "clusters")
	if !fileExists(dir) {
		return nil, nil
	}
	names, err := sortedDirs(dir)
	if err != nil {
		return nil, err
	}
	var out []model.EntryPoint
	for _, name := range names {
		if !fileExists(filepath.Join(dir, name, "kustomization.yaml")) {
			continue
		}
		cluster := name
		for _, c := range clusters {
			if c == name || strings.HasSuffix(c, "-"+name) {
				cluster = c
				break
			}
		}
		out = append(out, model.EntryPoint{Cluster: cluster, Namespace: "flux-system", Path: "clusters/" + name, Enabled: true})
	}
	return out, nil
}

// seedTopManifests proposes the kustomizations directly under manifests/ (or, for a directory
// without one, those one level down), except base.
func seedTopManifests(repoPath, cluster string) ([]model.EntryPoint, error) {
	dir := filepath.Join(repoPath, "manifests")
	if !fileExists(dir) {
		return nil, nil
	}
	names, err := sortedDirs(dir)
	if err != nil {
		return nil, err
	}
	var out []model.EntryPoint
	add := func(rel, name string) error {
		ep, ok, err := seedEntry(repoPath, rel, name, cluster)
		if ok {
			out = append(out, ep)
		}
		return err
	}
	for _, name := range names {
		if name == "base" {
			continue
		}
		if fileExists(filepath.Join(dir, name, "kustomization.yaml")) {
			if err := add("manifests/"+name, name); err != nil {
				return nil, err
			}
			continue
		}
		subs, err := sortedDirs(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		for _, sub := range subs {
			if err := add("manifests/"+name+"/"+sub, sub); err != nil {
				return nil, err
			}
		}
	}
	slices.SortStableFunc(out, func(a, b model.EntryPoint) int { return jscompat.LocaleCompare(a.Path, b.Path) })
	return out, nil
}

// seedEntry is the entry point of the kustomization at rel (a directory named name), as
// seedCandidates reads it; false when there is no kustomization.yaml.
func seedEntry(repoPath, rel, name, cluster string) (model.EntryPoint, bool, error) {
	kfile := filepath.Join(repoPath, filepath.FromSlash(rel), "kustomization.yaml")
	if !fileExists(kfile) {
		return model.EntryPoint{}, false, nil
	}
	text, err := os.ReadFile(kfile) // #nosec G304 -- a file inside the operator's checkout
	if err != nil {
		return model.EntryPoint{}, false, fmt.Errorf("read %s: %w", kfile, err)
	}
	ep := model.EntryPoint{Cluster: cluster, Namespace: name, Path: rel, Enabled: true}
	if jscompat.Trim(string(text)) == "" {
		ep.Enabled = false
		ep.Note = "empty kustomization"
	} else if parsed, err := manifest.Parse(text); err != nil {
		ep.Note = "kustomization.yaml does not parse"
	} else if ns, ok := manifest.AsMap(parsed).Get("namespace").(string); ok && ns != "" {
		ep.Namespace = ns
	}
	return ep, true, nil
}

func sortedDirs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	var names []string
	for _, e := range entries {
		if st, err := os.Stat(filepath.Join(dir, e.Name())); err == nil && st.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	slices.SortFunc(names, jscompat.Compare)
	return names, nil
}

// seedKubeconfigsUnder is SeedKubeconfigs over a subdirectory of the checkout ("" for all of it).
func seedKubeconfigsUnder(repoPath, sub string) (map[string]string, error) {
	files, err := walkYAML(filepath.Join(repoPath, sub), nil)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, f := range files {
		text, err := os.ReadFile(f) // #nosec G304 -- a file inside the operator's checkout
		if err != nil {
			continue
		}
		for _, name := range kubeconfigSecrets(text) {
			out[name] = MapKubeconfigName(name)
		}
	}
	return out, nil
}

// SeedIncludes returns the includes of the checkout's Flux GitRepositories that fetch the
// repository itself (repoURL): each included GitRepository found in the checkout becomes an
// include of its URL (as HTTPS for GitHub) and branch (Flux's default, master, without a ref).
// One that follows a tag, a semver range, a commit or a ref name cannot be followed by branch:
// it is left out with a warning, as is one whose URL is not https.
func SeedIncludes(repoPath, repoURL string) ([]model.RepoInclude, []string, error) {
	files, err := walkYAML(repoPath, nil)
	if err != nil {
		return nil, nil, err
	}
	var warnings []string
	type gitRepo struct {
		namespace, name string
		spec            map[string]any
	}
	var all []gitRepo
	for _, f := range files {
		text, err := os.ReadFile(f) // #nosec G304 -- a file inside the operator's checkout
		if err != nil {
			continue
		}
		dec := yaml.NewDecoder(bytes.NewReader(text))
		for {
			var doc map[string]any
			if err := dec.Decode(&doc); err != nil {
				break
			}
			apiVersion, _ := doc["apiVersion"].(string)
			if doc["kind"] != "GitRepository" || !strings.HasPrefix(apiVersion, "source.toolkit.fluxcd.io/") {
				continue
			}
			md, _ := doc["metadata"].(map[string]any)
			spec, _ := doc["spec"].(map[string]any)
			name, _ := md["name"].(string)
			ns, _ := md["namespace"].(string)
			all = append(all, gitRepo{namespace: ns, name: name, spec: spec})
		}
	}
	var out []model.RepoInclude
	seen := map[model.RepoInclude]bool{}
	for _, g := range all {
		if u, _ := g.spec["url"].(string); !SameRepo(u, repoURL) {
			continue
		}
		list, _ := g.spec["include"].([]any)
		for _, item := range list {
			m, _ := item.(map[string]any)
			ref, _ := m["repository"].(map[string]any)
			refName, _ := ref["name"].(string)
			i := slices.IndexFunc(all, func(o gitRepo) bool { return o.name == refName && o.namespace == g.namespace })
			if i < 0 {
				continue
			}
			url, _ := all[i].spec["url"].(string)
			refSpec, _ := all[i].spec["ref"].(map[string]any)
			branch, _ := refSpec["branch"].(string)
			if branch == "" {
				if other := otherRef(refSpec); other != "" {
					warnings = append(warnings, fmt.Sprintf("include of GitRepository %s left out: it follows %s, not a branch", refName, other))
					continue
				}
				branch = "master"
			}
			in := model.RepoInclude{URL: HTTPSURL(url), Branch: branch}
			if !strings.HasPrefix(in.URL, "https://") {
				warnings = append(warnings, fmt.Sprintf("include of GitRepository %s left out: %s is not an https URL", refName, url))
				continue
			}
			in.FromPath, _ = m["fromPath"].(string)
			if in.ToPath, _ = m["toPath"].(string); in.ToPath == "" {
				in.ToPath = refName
			}
			in.FromPath = strings.Trim(in.FromPath, "/")
			in.ToPath = strings.Trim(in.ToPath, "/")
			if !seen[in] {
				seen[in] = true
				out = append(out, in)
			}
		}
	}
	return out, warnings, nil
}

// otherRef names a GitRepository ref that is not a branch ("tag v1", ...), or "".
func otherRef(ref map[string]any) string {
	for _, k := range []string{"tag", "semver", "commit", "name"} {
		if v, ok := ref[k].(string); ok && v != "" {
			return k + " " + v
		}
	}
	return ""
}

var githubSSHRe = regexp.MustCompile(`(?i)^(?:ssh://)?git@github\.com[:/]([^/]+)/([^/]+?)(?:\.git)?/?$`)

// HTTPSURL turns an ssh URL of a GitHub repository into its https form (fetched without
// credentials); other URLs are returned as they are.
func HTTPSURL(u string) string {
	if m := githubSSHRe.FindStringSubmatch(strings.TrimSpace(u)); m != nil {
		return "https://github.com/" + m[1] + "/" + m[2] + ".git"
	}
	return u
}
