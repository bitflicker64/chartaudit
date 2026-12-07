// Package render turns a Helm chart into the list of container images it
// would deploy.
package render

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/cli"
	"helm.sh/helm/v3/pkg/cli/values"
	"helm.sh/helm/v3/pkg/getter"
	"helm.sh/helm/v3/pkg/registry"
	"helm.sh/helm/v3/pkg/release"
)

// Options mirrors the parts of `helm template` that change what gets rendered.
type Options struct {
	Chart       string // local path, chart name (with Repo) or oci:// reference
	Repo        string
	Version     string
	Release     string
	Namespace   string
	KubeVersion string
	APIVersions []string
	Values      values.Options
	// IncludeTests keeps `helm test` hooks, which a normal install never runs.
	IncludeTests bool
}

// Result is a rendered chart.
type Result struct {
	Name    string
	Version string
	Images  []Image
}

// Chart renders the chart and extracts its images.
func Chart(o Options) (*Result, error) {
	settings := cli.New()
	regClient, err := registry.NewClient(registry.ClientOptWriter(io.Discard))
	if err != nil {
		return nil, err
	}

	install := action.NewInstall(&action.Configuration{Log: func(string, ...any) {}})
	install.SetRegistryClient(regClient)
	install.DryRun = true
	install.ClientOnly = true
	install.Replace = true
	install.ReleaseName = o.Release
	install.Namespace = o.Namespace
	install.APIVersions = chartutil.VersionSet(o.APIVersions)
	install.RepoURL = o.Repo
	install.Version = o.Version
	if o.KubeVersion != "" {
		kv, err := chartutil.ParseKubeVersion(o.KubeVersion)
		if err != nil {
			return nil, fmt.Errorf("invalid --kube-version: %w", err)
		}
		install.KubeVersion = kv
	}

	path, err := install.LocateChart(o.Chart, settings)
	if err != nil {
		return nil, fmt.Errorf("locate chart: %w", err)
	}
	ch, err := loader.Load(path)
	if err != nil {
		return nil, fmt.Errorf("load chart: %w", err)
	}
	if deps := ch.Metadata.Dependencies; deps != nil {
		if err := action.CheckDependencies(ch, deps); err != nil {
			return nil, fmt.Errorf("%w (run `helm dependency build %s`)", err, o.Chart)
		}
	}
	vals, err := o.Values.MergeValues(getter.All(settings))
	if err != nil {
		return nil, fmt.Errorf("merge values: %w", err)
	}
	rel, err := install.Run(ch, vals)
	if err != nil {
		return nil, fmt.Errorf("render chart: %w", err)
	}
	if rel == nil {
		return nil, errors.New("render chart: no release produced")
	}

	manifests := []string{rel.Manifest}
	for _, h := range rel.Hooks {
		if !o.IncludeTests && isTestOnly(h) {
			continue
		}
		manifests = append(manifests, h.Manifest)
	}
	images, err := Images(strings.Join(manifests, "\n---\n"))
	if err != nil {
		return nil, err
	}
	return &Result{Name: ch.Metadata.Name, Version: ch.Metadata.Version, Images: images}, nil
}

func isTestOnly(h *release.Hook) bool {
	for _, e := range h.Events {
		if e != release.HookTest {
			return false
		}
	}
	return len(h.Events) > 0
}
