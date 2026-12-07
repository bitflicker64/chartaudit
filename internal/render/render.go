// Package render answers one question: if I install this chart with these
// values, which images end up running?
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

// Options are the `helm template` settings that can change the output.
type Options struct {
	Chart       string // local path, chart name (with Repo) or oci:// reference
	Repo        string
	Version     string
	Release     string
	Namespace   string
	KubeVersion string
	APIVersions []string
	Values      values.Options
	// IncludeTests also counts `helm test` pods. Off by default, because a
	// normal install never starts them.
	IncludeTests bool
}

// Result is what we got out of one chart.
type Result struct {
	Name    string
	Version string
	Images  []Image
}

// Chart renders the chart the way `helm template` would and picks out the
// images. No cluster needed.
func Chart(o Options) (*Result, error) {
	settings := cli.New()
	regClient, err := registry.NewClient(registry.ClientOptWriter(io.Discard))
	if err != nil {
		return nil, err
	}

	// A client-only dry run is exactly what `helm template` does under the hood.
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
	// Without the subcharts we'd quietly report fewer images than you'd really
	// deploy, so stop here and say how to fix it.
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

	// Hooks come back separately from the main manifest. A migration Job in a
	// pre-install hook pulls an image like anything else, so add them back.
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

// isTestOnly is true for hooks that only run on `helm test`. A hook that is
// both a test and, say, pre-install still counts.
func isTestOnly(h *release.Hook) bool {
	for _, e := range h.Events {
		if e != release.HookTest {
			return false
		}
	}
	return len(h.Events) > 0
}
