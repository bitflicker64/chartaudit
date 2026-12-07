package render

import (
	"reflect"
	"testing"

	"helm.sh/helm/v3/pkg/cli/values"
)

// One of each kind we care about, plus a ConfigMap with an "image" key that
// must not be picked up.
const fixture = `
apiVersion: v1
kind: Pod
metadata: {name: p}
spec:
  containers: [{name: a, image: reg/a:1}]
  ephemeralContainers: [{name: d, image: reg/debug:1}]
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: s}
spec:
  template:
    spec:
      initContainers: [{name: i, image: reg/init:1}]
      containers: [{name: a, image: reg/a:1}]
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: d}
spec: {template: {spec: {containers: [{name: a, image: reg/ds:1}]}}}
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: c}
spec:
  jobTemplate:
    spec: {template: {spec: {containers: [{name: a, image: reg/cron:1}]}}}
---
apiVersion: v1
kind: List
items:
  - apiVersion: apps/v1
    kind: Deployment
    metadata: {name: listed}
    spec: {template: {spec: {containers: [{name: a, image: reg/listed:1}]}}}
---
# not a workload: an image key here must be ignored
apiVersion: v1
kind: ConfigMap
metadata: {name: cm}
data: {image: reg/ignored:1}
---
`

func TestImages(t *testing.T) {
	got, err := Images(fixture)
	if err != nil {
		t.Fatal(err)
	}
	want := []Image{
		{Ref: "reg/a:1", UsedBy: []string{"Pod/p", "StatefulSet/s"}},
		{Ref: "reg/cron:1", UsedBy: []string{"CronJob/c"}},
		{Ref: "reg/debug:1", UsedBy: []string{"Pod/p"}},
		{Ref: "reg/ds:1", UsedBy: []string{"DaemonSet/d"}},
		{Ref: "reg/init:1", UsedBy: []string{"StatefulSet/s"}},
		{Ref: "reg/listed:1", UsedBy: []string{"Deployment/listed"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestChart(t *testing.T) {
	tests := []struct {
		name string
		opts Options
		want []string
	}{
		{
			name: "defaults include install hooks but not test hooks",
			want: []string{"example.test/app:1.0", "example.test/migrate:1", "example.test/wait:2"},
		},
		{
			name: "values change what is deployed",
			opts: Options{Values: values.Options{Values: []string{"worker.enabled=true", "image.tag=2.0"}}, IncludeTests: true},
			want: []string{
				"example.test/app:2.0", "example.test/migrate:1", "example.test/smoke:1",
				"example.test/wait:2", "example.test/worker",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.opts.Chart, tc.opts.Release = "../../testdata/chart", "r"
			res, err := Chart(tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, img := range res.Images {
				got = append(got, img.Ref)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
