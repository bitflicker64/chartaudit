// chartaudit renders a Helm chart and tells you how much you can trust the
// images in it: are they pinned, and is anything signed?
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

// Separate codes so CI can tell "your chart failed the rules" apart from
// "the tool itself couldn't run".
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

// version comes from the module info, so `go install ...@v0.1.0` reports the
// right tag without any build flags.
func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "v0.1.0-dev"
}

// config is everything read from the command line.
type config struct {
	render      render.Options
	format      string
	policy      report.Policy
	pin         bool
	offline     bool
	version     bool
	timeout     time.Duration
	concurrency int
}

func parseArgs(args []string, stderr io.Writer) (config, error) {
	var (
		c      config
		failOn []string
	)
	o := &c.render

	// pflag instead of the standard library, so flags work after the chart path
	// too, like they do with helm.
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
	fs.StringVar(&c.format, "format", "table", "output format: table, json or markdown")
	fs.StringSliceVar(&failOn, "fail-on", nil, "exit 1 on: unpinned, unsigned (comma separated)")
	fs.BoolVar(&c.pin, "pin", false, "print digest-pinned references instead of the report")
	fs.BoolVar(&c.offline, "offline", false, "render only, do not contact registries")
	fs.DurationVar(&c.timeout, "timeout", time.Minute, "registry timeout per image")
	fs.IntVar(&c.concurrency, "concurrency", 4, "images checked in parallel")
	fs.BoolVar(&c.version, "build-version", false, "print chartaudit's version")
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return c, err
	}
	if c.version {
		return c, nil
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return c, errors.New("expected exactly one chart")
	}
	o.Chart = fs.Arg(0)

	// Catch bad flags now, before spending time on rendering and lookups.
	policy, err := report.ParsePolicy(failOn)
	if err != nil {
		return c, err
	}
	c.policy = policy
	switch {
	case c.format != "table" && c.format != "json" && c.format != "markdown":
		return c, fmt.Errorf("unknown format %q", c.format)
	case c.offline && c.policy.Unsigned:
		return c, errors.New("--fail-on unsigned needs registry access, drop --offline")
	case c.concurrency < 1:
		return c, errors.New("--concurrency must be at least 1")
	}
	return c, nil
}

// audit looks up every image, a few at a time.
func audit(ctx context.Context, c config, chart *render.Result) report.Report {
	rep := report.Report{Chart: chart.Name, Version: chart.Version, Images: make([]report.Image, len(chart.Images))}
	reg := registry.NewRemote("chartaudit/" + version())

	var wg sync.WaitGroup
	slots := make(chan struct{}, c.concurrency)
	for i, img := range chart.Images {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()

			var res registry.Result
			if c.offline {
				res = registry.Offline(img.Ref)
			} else {
				imgCtx, cancel := context.WithTimeout(ctx, c.timeout)
				defer cancel()
				res = registry.Inspect(imgCtx, reg, img.Ref)
			}
			// Each goroutine writes its own slot, so no lock and the order stays.
			rep.Images[i] = report.Image{Result: res, UsedBy: img.UsedBy}
		}()
	}
	wg.Wait()
	return rep
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}

	c, err := parseArgs(args, stderr)
	switch {
	case errors.Is(err, pflag.ErrHelp):
		return exitOK
	case err != nil:
		return fail(err)
	case c.version:
		fmt.Fprintln(stdout, version())
		return exitOK
	}

	chart, err := render.Chart(c.render)
	if err != nil {
		return fail(err)
	}
	if len(chart.Images) == 0 {
		fmt.Fprintln(stderr, "warning: the rendered chart has no container images")
	}
	rep := audit(ctx, c, chart)

	if c.pin {
		for _, image := range report.Pins(stdout, rep) {
			fmt.Fprintf(stderr, "warning: no digest for %s\n", image)
		}
	} else if err := report.Write(stdout, rep, c.format); err != nil {
		return fail(err)
	}

	// Violations go to stderr so stdout stays clean for json and --pin.
	violations := c.policy.Violations(rep)
	for _, v := range violations {
		fmt.Fprintln(stderr, "policy:", v)
	}
	if len(violations) > 0 {
		return exitPolicy
	}
	return exitOK
}
