// Command chartaudit audits the supply-chain trust of the images a Helm chart
// deploys.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"sync"
	"time"

	"github.com/spf13/pflag"

	"github.com/bitflicker64/chartaudit/internal/registry"
	"github.com/bitflicker64/chartaudit/internal/render"
	"github.com/bitflicker64/chartaudit/internal/report"
)

const (
	exitOK     = 0
	exitPolicy = 1 // --fail-on matched
	exitError  = 2 // bad usage, or the chart could not be rendered
)

const usage = `chartaudit audits the images a Helm chart would actually deploy.

Usage:
  chartaudit [flags] CHART

CHART is a local directory or .tgz, a chart name used with --repo, or an
oci:// reference.

Flags:
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "v0.1.0-dev"
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var (
		o           render.Options
		format      string
		failOn      []string
		pin         bool
		offline     bool
		showVersion bool
		timeout     time.Duration
		concurrency int
	)
	fs := pflag.NewFlagSet("chartaudit", pflag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringArrayVarP(&o.Values.ValueFiles, "values", "f", nil, "values file (repeatable)")
	fs.StringArrayVar(&o.Values.Values, "set", nil, "set a value, key=val (repeatable)")
	fs.StringArrayVar(&o.Values.StringValues, "set-string", nil, "set a string value (repeatable)")
	fs.StringArrayVar(&o.Values.FileValues, "set-file", nil, "set a value from a file (repeatable)")
	fs.StringVar(&o.Repo, "repo", "", "chart repository URL")
	fs.StringVar(&o.Version, "version", "", "chart version (with --repo or oci://)")
	fs.StringVar(&o.Release, "release-name", "chartaudit", "release name used for rendering")
	fs.StringVarP(&o.Namespace, "namespace", "n", "default", "namespace used for rendering")
	fs.StringVar(&o.KubeVersion, "kube-version", "v1.31.0", "Kubernetes version used for rendering")
	fs.StringArrayVarP(&o.APIVersions, "api-versions", "a", nil, "extra API versions for .Capabilities (repeatable)")
	fs.BoolVar(&o.IncludeTests, "include-tests", false, "also audit images of `helm test` hooks")
	fs.StringVar(&format, "format", "table", "output format: table, json or markdown")
	fs.StringSliceVar(&failOn, "fail-on", nil, "exit 1 on: unpinned, unsigned (comma separated)")
	fs.BoolVar(&pin, "pin", false, "print digest-pinned references instead of the report")
	fs.BoolVar(&offline, "offline", false, "render only, do not contact registries")
	fs.DurationVar(&timeout, "timeout", time.Minute, "registry timeout per image")
	fs.IntVar(&concurrency, "concurrency", 4, "images checked in parallel")
	fs.BoolVar(&showVersion, "build-version", false, "print chartaudit's version")
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}

	fail := func(err error) int {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return exitOK
		}
		return fail(err)
	}
	if showVersion {
		fmt.Fprintln(stdout, version())
		return exitOK
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return exitError
	}
	o.Chart = fs.Arg(0)

	policy, err := report.ParsePolicy(failOn)
	if err != nil {
		return fail(err)
	}
	switch {
	case format != "table" && format != "json" && format != "markdown":
		return fail(fmt.Errorf("unknown format %q", format))
	case offline && policy.Unsigned:
		return fail(errors.New("--fail-on unsigned needs registry access, drop --offline"))
	case concurrency < 1:
		return fail(errors.New("--concurrency must be at least 1"))
	}

	chart, err := render.Chart(o)
	if err != nil {
		return fail(err)
	}
	if len(chart.Images) == 0 {
		fmt.Fprintln(stderr, "warning: the rendered chart has no container images")
	}

	rep := report.Report{Chart: chart.Name, Version: chart.Version, Images: make([]report.Image, len(chart.Images))}
	reg := registry.NewRemote("chartaudit/" + version())
	var wg sync.WaitGroup
	slots := make(chan struct{}, concurrency)
	for i, img := range chart.Images {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()

			var res registry.Result
			if offline {
				res = registry.Offline(img.Ref)
			} else {
				imgCtx, cancel := context.WithTimeout(ctx, timeout)
				defer cancel()
				res = registry.Inspect(imgCtx, reg, img.Ref)
			}
			rep.Images[i] = report.Image{Result: res, UsedBy: img.UsedBy}
		}()
	}
	wg.Wait()

	if pin {
		for _, image := range report.Pins(stdout, rep) {
			fmt.Fprintf(stderr, "warning: no digest for %s\n", image)
		}
	} else if err := report.Write(stdout, rep, format); err != nil {
		return fail(err)
	}

	violations := policy.Violations(rep)
	for _, v := range violations {
		fmt.Fprintln(stderr, "policy:", v)
	}
	if len(violations) > 0 {
		return exitPolicy
	}
	return exitOK
}
