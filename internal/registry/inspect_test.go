package registry

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	ggcr "github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// server starts an in-memory registry, so no test touches the network.
// Requests whose path contains a value of broken fail with HTTP 403.
func server(t *testing.T, broken ...string) string {
	t.Helper()
	reg := ggcr.New(ggcr.WithReferrersSupport(true), ggcr.Logger(log.New(io.Discard, "", 0)))
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, b := range broken {
			if r.Method != http.MethodPut && strings.Contains(r.URL.Path, b) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		reg.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "http://")
}

func ref(t *testing.T, s string) name.Reference {
	t.Helper()
	r, err := name.ParseReference(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func push(t *testing.T, to string, img v1.Image) v1.Hash {
	t.Helper()
	if err := remote.Write(ref(t, to), img); err != nil {
		t.Fatal(err)
	}
	h, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func image(t *testing.T) v1.Image {
	t.Helper()
	img, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// layered is a one-layer image whose layer carries an annotation, which is how
// both cosign .att tags and buildkit record a predicate type.
func layered(t *testing.T, key, predicate string) v1.Image {
	t.Helper()
	img, err := mutate.Append(mutate.MediaType(empty.Image, types.OCIManifestSchema1), mutate.Addendum{
		Layer:       static.NewLayer([]byte(predicate), types.MediaType("application/vnd.in-toto+json")),
		Annotations: map[string]string{key: predicate},
	})
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func inspect(t *testing.T, image string) Result {
	t.Helper()
	return Inspect(context.Background(), NewRemote("test"), image)
}

func statuses(r Result) [3]Status {
	return [3]Status{r.Signature.Status, r.Attestation.Status, r.SBOM.Status}
}

func TestPinOf(t *testing.T) {
	for image, want := range map[string]Pin{
		"nginx":                        PinLatest,
		"nginx:latest":                 PinLatest,
		"host:5000/nginx":              PinLatest,
		"host:5000/nginx:1.2":          PinTag,
		"nginx:1.2@sha256:abc":         PinDigest,
		"quay.io/a/b@sha256:abc":       PinDigest,
		"quay.io/a/b:latest@sha256:ab": PinDigest,
	} {
		if got := PinOf(image); got != want {
			t.Errorf("PinOf(%q) = %s, want %s", image, got, want)
		}
	}
}

func TestInspectBareImage(t *testing.T) {
	host := server(t)
	digest := push(t, host+"/app:1", image(t))

	got := inspect(t, host+"/app:1")
	if want := [3]Status{No, No, No}; statuses(got) != want {
		t.Fatalf("got %v %v, want %v", statuses(got), got.Errors, want)
	}
	if want := host + "/app:1@" + digest.String(); got.PinnedRef() != want {
		t.Errorf("PinnedRef = %q, want %q", got.PinnedRef(), want)
	}
}

func TestInspectCosignTags(t *testing.T) {
	host := server(t)
	digest := push(t, host+"/app:1", image(t))
	base := host + "/app:sha256-" + digest.Hex
	push(t, base+".sig", image(t))
	push(t, base+".att", layered(t, "predicateType", "https://spdx.dev/Document"))

	got := inspect(t, host+"/app:1")
	if want := [3]Status{Yes, Yes, Yes}; statuses(got) != want {
		t.Fatalf("got %v %v, want %v", statuses(got), got.Errors, want)
	}
}

func TestInspectSigstoreBundleReferrers(t *testing.T) {
	for _, tc := range []struct {
		predicate string
		want      [3]Status
	}{
		{"https://sigstore.dev/cosign/sign/v1", [3]Status{Yes, No, No}},
		{"https://slsa.dev/provenance/v1", [3]Status{No, Yes, No}},
		{"https://cyclonedx.org/bom", [3]Status{No, Yes, Yes}},
	} {
		host := server(t)
		subject := image(t)
		push(t, host+"/app:1", subject)
		desc, err := remote.Head(ref(t, host+"/app:1"))
		if err != nil {
			t.Fatal(err)
		}
		bundle := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
		bundle = mutate.ConfigMediaType(bundle, "application/vnd.dev.sigstore.bundle.v0.3+json")
		bundle = mutate.Annotations(bundle, map[string]string{"dev.sigstore.bundle.predicateType": tc.predicate}).(v1.Image)
		bundle = mutate.Subject(bundle, *desc).(v1.Image)
		h, err := bundle.Digest()
		if err != nil {
			t.Fatal(err)
		}
		push(t, host+"/app@"+h.String(), bundle)

		got := inspect(t, host+"/app:1")
		if statuses(got) != tc.want {
			t.Errorf("%s: got %v %v, want %v", tc.predicate, statuses(got), got.Errors, tc.want)
		}
	}
}

func TestInspectBuildkitAttestationIsNotASignature(t *testing.T) {
	host := server(t)
	platform := image(t)
	platformDigest, err := platform.Digest()
	if err != nil {
		t.Fatal(err)
	}
	idx := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: platform},
		mutate.IndexAddendum{
			Add: layered(t, "in-toto.io/predicate-type", "https://slsa.dev/provenance/v1"),
			Descriptor: v1.Descriptor{Annotations: map[string]string{
				"vnd.docker.reference.type":   "attestation-manifest",
				"vnd.docker.reference.digest": platformDigest.String(),
			}},
		})
	if err := remote.WriteIndex(ref(t, host+"/app:1"), idx); err != nil {
		t.Fatal(err)
	}

	got := inspect(t, host+"/app:1")
	if want := [3]Status{No, Yes, No}; statuses(got) != want {
		t.Fatalf("got %v %v, want %v", statuses(got), got.Errors, want)
	}
	if want := []string{"buildkit-unsigned"}; !reflect.DeepEqual(got.Attestation.Sources, want) {
		t.Errorf("sources = %v, want %v", got.Attestation.Sources, want)
	}
}

// This is the one I care about most. A blocked lookup must not read as
// "unsigned", and definitely not as "signed".
func TestInspectFailedLookupIsUnknownNotNo(t *testing.T) {
	host := server(t, ".sig")
	push(t, host+"/app:1", image(t))

	got := inspect(t, host+"/app:1")
	if want := [3]Status{Unknown, No, No}; statuses(got) != want {
		t.Fatalf("got %v, want %v", statuses(got), want)
	}
	if len(got.Errors) == 0 {
		t.Error("want the failure reported")
	}
}

func TestInspectMissingImage(t *testing.T) {
	got := inspect(t, server(t)+"/gone:1")
	if want := [3]Status{Unknown, Unknown, Unknown}; statuses(got) != want {
		t.Fatalf("got %v, want %v", statuses(got), want)
	}
	if got.Digest != "" || got.PinnedRef() != "" || len(got.Errors) != 1 {
		t.Errorf("unexpected result: %+v", got)
	}
}
