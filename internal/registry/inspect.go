// Package registry reports, for one image, whether it is digest-pinned and
// whether signatures, attestations and SBOMs are published next to it.
//
// It checks presence only. Nothing here verifies a signature or a signer.
package registry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

// Status is a tri-state answer: a failed lookup is never reported as "no".
type Status string

const (
	Yes     Status = "yes"
	No      Status = "no"
	Unknown Status = "unknown"
)

// Pin describes how the chart references the image.
type Pin string

const (
	PinDigest Pin = "digest"
	PinTag    Pin = "tag"
	PinLatest Pin = "latest" // the latest tag, or no tag at all
)

// Finding is one presence check and where the artifacts were found.
type Finding struct {
	Status  Status   `json:"status"`
	Sources []string `json:"sources,omitempty"`
}

// Result is everything known about one image.
type Result struct {
	Image       string   `json:"image"`
	Pin         Pin      `json:"pin"`
	Digest      string   `json:"digest,omitempty"`
	Signature   Finding  `json:"signature"`
	Attestation Finding  `json:"attestation"`
	SBOM        Finding  `json:"sbom"`
	Errors      []string `json:"errors,omitempty"`
}

// PinnedRef is the image reference with its digest appended, or "" if the
// digest could not be resolved.
func (r Result) PinnedRef() string {
	if r.Digest == "" {
		return ""
	}
	if r.Pin == PinDigest {
		return r.Image
	}
	return r.Image + "@" + r.Digest
}

// Registry is the set of read operations the checks need.
type Registry interface {
	// Head returns the descriptor a reference points to.
	Head(ctx context.Context, ref name.Reference) (*v1.Descriptor, error)
	Manifest(ctx context.Context, ref name.Reference) ([]byte, error)
	Referrers(ctx context.Context, d name.Digest) ([]v1.Descriptor, error)
}

// PinOf classifies a reference without touching the network.
func PinOf(image string) Pin {
	if strings.Contains(image, "@") {
		return PinDigest
	}
	last := image[strings.LastIndex(image, "/")+1:]
	_, tag, ok := strings.Cut(last, ":")
	if !ok || tag == "latest" {
		return PinLatest
	}
	return PinTag
}

// Offline returns a result carrying only what the reference itself tells us.
func Offline(image string) Result {
	r := Result{
		Image:       image,
		Pin:         PinOf(image),
		Signature:   Finding{Status: Unknown},
		Attestation: Finding{Status: Unknown},
		SBOM:        Finding{Status: Unknown},
	}
	if _, digest, ok := strings.Cut(image, "@"); ok {
		r.Digest = digest
	}
	return r
}

// Inspect runs every check for one image. Lookup failures are recorded on the
// result rather than returned, so one bad image does not stop the audit.
func Inspect(ctx context.Context, reg Registry, image string) Result {
	res := Offline(image)

	ref, err := name.ParseReference(image)
	if err != nil {
		res.Errors = append(res.Errors, "invalid reference: "+err.Error())
		return res
	}
	desc, err := reg.Head(ctx, ref)
	if err != nil {
		res.Errors = append(res.Errors, "resolve digest: "+describe(err))
		return res
	}
	res.Digest = desc.Digest.String()

	c := &checks{ctx: ctx, reg: reg, repo: ref.Context(), res: &res}
	c.cosignTags(desc.Digest)
	c.referrers(desc.Digest)
	if desc.MediaType.IsIndex() {
		c.buildkit(desc.Digest)
	}

	res.Signature = c.sig.finding()
	res.Attestation = c.att.finding()
	res.SBOM = c.sbom.finding()
	return res
}

type tally struct {
	sources []string
	failed  bool // a lookup that could have found this artifact did not finish
}

func (t *tally) add(source string) {
	if !slices.Contains(t.sources, source) {
		t.sources = append(t.sources, source)
	}
}

func (t *tally) finding() Finding {
	switch {
	case len(t.sources) > 0:
		return Finding{Status: Yes, Sources: t.sources}
	case t.failed:
		return Finding{Status: Unknown}
	default:
		return Finding{Status: No}
	}
}

type checks struct {
	ctx            context.Context
	reg            Registry
	repo           name.Repository
	res            *Result
	sig, att, sbom tally
}

func (c *checks) fail(what string, err error, affected ...*tally) {
	c.res.Errors = append(c.res.Errors, what+": "+describe(err))
	for _, t := range affected {
		t.failed = true
	}
}

// cosignTags looks for the sha256-<hex>.{sig,att,sbom} tags cosign writes.
func (c *checks) cosignTags(digest v1.Hash) {
	base := digest.Algorithm + "-" + digest.Hex
	for _, s := range []struct {
		suffix string
		t      *tally
	}{{".sig", &c.sig}, {".att", &c.att}, {".sbom", &c.sbom}} {
		tag := c.repo.Tag(base + s.suffix)
		_, err := c.reg.Head(c.ctx, tag)
		if isNotFound(err) {
			continue
		}
		if err != nil {
			c.fail("check "+s.suffix+" tag", err, s.t)
			continue
		}
		s.t.add("cosign-tag")
		if s.suffix == ".att" {
			c.sbomInAttestations(tag)
		}
	}
}

// sbomInAttestations marks an SBOM when a cosign .att image carries one.
func (c *checks) sbomInAttestations(tag name.Tag) {
	m, err := c.manifest(tag)
	if err != nil {
		c.fail("read .att manifest", err, &c.sbom)
		return
	}
	for _, l := range m.Layers {
		if isSBOM(l.Annotations["predicateType"]) {
			c.sbom.add("cosign-tag")
		}
	}
}

// referrers covers the OCI 1.1 referrers API and its tag fallback.
func (c *checks) referrers(digest v1.Hash) {
	descs, err := c.reg.Referrers(c.ctx, c.repo.Digest(digest.String()))
	if err != nil {
		c.fail("list referrers", err, &c.sig, &c.att, &c.sbom)
		return
	}
	for _, d := range descs {
		t := strings.ToLower(d.ArtifactType)
		switch {
		case strings.HasPrefix(t, "application/vnd.dev.sigstore.bundle"):
			c.bundle(d)
		case strings.HasPrefix(t, "application/vnd.dev.cosign.artifact.sig"):
			c.sig.add("referrer")
		case strings.HasPrefix(t, "application/vnd.cncf.notary.signature"):
			c.sig.add("notation")
		case isSBOM(t):
			c.sbom.add("referrer")
		case strings.HasPrefix(t, "application/vnd.dev.cosign.artifact.att"),
			strings.Contains(t, "in-toto"):
			c.att.add("referrer")
		}
	}
}

// bundle sorts a sigstore bundle into signature or attestation. Cosign uses
// the same artifact type for both and tells them apart with annotations.
func (c *checks) bundle(d v1.Descriptor) {
	predicate := d.Annotations["dev.sigstore.bundle.predicateType"]
	content := d.Annotations["dev.sigstore.bundle.content"]
	switch {
	case content == "message-signature" || predicate == "https://sigstore.dev/cosign/sign/v1":
		c.sig.add("sigstore-bundle")
	case predicate != "":
		c.att.add("sigstore-bundle")
		if isSBOM(predicate) {
			c.sbom.add("sigstore-bundle")
		}
	default:
		c.res.Errors = append(c.res.Errors, "found a sigstore bundle without type annotations")
		c.sig.failed = true
		c.att.failed = true
	}
}

// buildkit reads the attestation manifests docker buildx stores inside an
// image index. They are not signed, so they never count as a signature.
func (c *checks) buildkit(digest v1.Hash) {
	raw, err := c.reg.Manifest(c.ctx, c.repo.Digest(digest.String()))
	if err != nil {
		c.fail("read image index", err, &c.att, &c.sbom)
		return
	}
	idx, err := v1.ParseIndexManifest(strings.NewReader(string(raw)))
	if err != nil {
		c.fail("parse image index", err, &c.att, &c.sbom)
		return
	}
	for _, m := range idx.Manifests {
		if m.Annotations["vnd.docker.reference.type"] != "attestation-manifest" {
			continue
		}
		am, err := c.manifest(c.repo.Digest(m.Digest.String()))
		if err != nil {
			c.fail("read buildkit attestation", err, &c.att, &c.sbom)
			return
		}
		for _, l := range am.Layers {
			predicate := l.Annotations["in-toto.io/predicate-type"]
			if isSBOM(predicate) {
				c.sbom.add("buildkit-unsigned")
			} else if predicate != "" {
				c.att.add("buildkit-unsigned")
			}
		}
		// One platform is enough to answer "is anything published".
		return
	}
}

func (c *checks) manifest(ref name.Reference) (*v1.Manifest, error) {
	raw, err := c.reg.Manifest(c.ctx, ref)
	if err != nil {
		return nil, err
	}
	return v1.ParseManifest(strings.NewReader(string(raw)))
}

func isSBOM(s string) bool {
	s = strings.ToLower(s)
	return strings.Contains(s, "spdx") || strings.Contains(s, "cyclonedx")
}

func isNotFound(err error) bool {
	var te *transport.Error
	return errors.As(err, &te) && te.StatusCode == http.StatusNotFound
}

// describe keeps registry errors short and readable.
func describe(err error) string {
	var te *transport.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.As(err, &te) && te.StatusCode == http.StatusTooManyRequests:
		return "rate limited by registry (docker login raises the limit)"
	case errors.As(err, &te) && (te.StatusCode == http.StatusUnauthorized || te.StatusCode == http.StatusForbidden):
		return fmt.Sprintf("access denied (HTTP %d); is the image private or missing?", te.StatusCode)
	case errors.As(err, &te) && te.StatusCode == http.StatusNotFound:
		return "not found in registry"
	}
	return err.Error()
}
