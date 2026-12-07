package report

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/bitflicker64/chartaudit/internal/registry"
)

func sample() Report {
	img := func(ref, digest string, sig registry.Status) Image {
		r := registry.Offline(ref)
		if digest != "" {
			r.Digest = digest
		}
		r.Signature.Status = sig
		return Image{Result: r, UsedBy: []string{"Deployment/x"}}
	}
	return Report{Chart: "demo", Version: "1", Images: []Image{
		img("a@sha256:1", "", registry.Yes),
		img("b:1.0", "sha256:2", registry.No),
		img("c:latest", "", registry.Unknown),
	}}
}

func TestViolations(t *testing.T) {
	for _, tc := range []struct {
		failOn []string
		want   []string
	}{
		{nil, nil},
		{[]string{"unpinned"}, []string{"unpinned: b:1.0", "unpinned: c:latest"}},
		{[]string{"unsigned"}, []string{"unsigned: b:1.0", "unsigned (could not check): c:latest"}},
	} {
		p, err := ParsePolicy(tc.failOn)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Violations(sample()); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%v: got %v, want %v", tc.failOn, got, tc.want)
		}
	}
	if _, err := ParsePolicy([]string{"unsignd"}); err == nil {
		t.Error("a typo in --fail-on must be an error, not a silent pass")
	}
}

func TestPins(t *testing.T) {
	var out bytes.Buffer
	missing := Pins(&out, sample())
	if want := "a@sha256:1\nb:1.0@sha256:2\n"; out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
	if want := []string{"c:latest"}; !reflect.DeepEqual(missing, want) {
		t.Errorf("missing = %v, want %v", missing, want)
	}
}

func TestWrite(t *testing.T) {
	for _, format := range []string{"table", "markdown", "json"} {
		var out bytes.Buffer
		if err := Write(&out, sample(), format); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "b:1.0") {
			t.Errorf("%s output is missing an image:\n%s", format, out.String())
		}
	}
}
