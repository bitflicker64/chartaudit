// Package registry looks at one image and tells you if it's pinned, and if
// anyone published a signature, attestation or SBOM next to it.
//
// Important: it only checks that those things exist. It does not verify them.
// A "yes" here says nothing about who signed.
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

// Status has three values on purpose. If a lookup fails we say "unknown",
// because saying "no" would be making something up.
type Status string

const (
	Yes     Status = "yes"
	No      Status = "no"
	Unknown Status = "unknown"
)

// Pin is how the chart refers to the image.
type Pin string

const (
	PinDigest Pin = "digest"
	PinTag    Pin = "tag"
	PinLatest Pin = "latest" // :latest, or no tag, which means the same thing
)

// Finding is the answer for one column, plus where we found it.
type Finding struct {
	Status  Status   `json:"status"`
	Sources []string `json:"sources,omitempty"`
}

// Result is everything we learned about one image.
type Result struct {
	Image       string   `json:"image"`
	Pin         Pin      `json:"pin"`
	Digest      string   `json:"digest,omitempty"`
	Signature   Finding  `json:"signature"`
	Attestation Finding  `json:"attestation"`
	SBOM        Finding  `json:"sbom"`
	Errors      []string `json:"errors,omitempty"`
}

// PinnedRef is what you'd paste into values.yaml. Empty if we never got a
// digest. The repo and tag stay the way the chart wrote them.
func (r Result) PinnedRef() string {
	if r.Digest == "" {
		return ""
	}
	if r.Pin == PinDigest {
		return r.Image
	}
	return r.Image + "@" + r.Digest
}

// Registry is the few read calls the checks need. It's an interface so the
// network part can be swapped out.
type Registry interface {
	// Head asks what a reference points to without downloading it.
	Head(ctx context.Context, ref name.Reference) (*v1.Descriptor, error)
	Manifest(ctx context.Context, ref name.Reference) ([]byte, error)
	Referrers(ctx context.Context, d name.Digest) ([]v1.Descriptor, error)
}

// PinOf only reads the string, no network.
func PinOf(image string) Pin {
	if strings.Contains(image, "@") {
		return PinDigest
	}
	// Only look after the last slash, otherwise the port in host:5000/app gets
	// mistaken for a tag.
	last := image[strings.LastIndex(image, "/")+1:]
	_, tag, ok := strings.Cut(last, ":")
	if !ok || tag == "latest" {
		return PinLatest
	}
	return PinTag
}

// Offline fills in what the reference alone can tell us and leaves the rest
// unknown.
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

// Inspect runs all the checks for one image. It never returns an error: if
// something breaks it gets noted on the result, so one private or missing image
// doesn't kill the whole run.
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

// tally collects hits for one column.
type tally struct {
	sources []string
	failed  bool // something we needed to check didn't work
}

func (t *tally) add(source string) {
	if !slices.Contains(t.sources, source) {
		t.sources = append(t.sources, source)
	}
}

// finding turns the hits into an answer. One hit is enough for "yes", even if
// another lookup failed.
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

// checks is the working state while we look at a single image.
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

// cosignTags looks for cosign's old naming trick: for an image sha256:abc it
// pushes tags called sha256-abc.sig, .att and .sbom into the same repo.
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

// sbomInAttestations peeks inside the .att image. People often attach the SBOM
// as an attestation and never push a .sbom tag.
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

// referrers is the newer way, where artifacts point back at the image (OCI
// 1.1). The library handles registries that don't support the API yet.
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

// bundle handles sigstore bundles. Annoyingly, signatures and attestations
// share one artifact type, so the annotations are the only way to tell them
// apart.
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
		// Could be either one. Don't guess.
		c.res.Errors = append(c.res.Errors, "found a sigstore bundle without type annotations")
		c.sig.failed = true
		c.att.failed = true
	}
}

// buildkit reads the provenance that docker buildx tucks inside the image
// index. It's useful, but nobody signs it, so it never counts as a signature.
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
		// We only want to know if anything is published, so one platform is
		// enough and saves pulls against rate limits.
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

// describe turns registry errors into something a person can act on.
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
