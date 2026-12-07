package registry

import (
	"context"
	"net/http"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Remote talks to real registries. It uses the default keychain, so existing
// `docker login` credentials apply and everything else is anonymous.
type Remote struct {
	opts []remote.Option
}

// NewRemote returns a Remote that retries rate limits and server errors.
func NewRemote(userAgent string) *Remote {
	return &Remote{opts: []remote.Option{
		remote.WithAuthFromKeychain(authn.DefaultKeychain),
		remote.WithUserAgent(userAgent),
		remote.WithRetryBackoff(remote.Backoff{Duration: time.Second, Factor: 2, Steps: 4}),
		remote.WithRetryStatusCodes(
			http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway,
			http.StatusServiceUnavailable, http.StatusGatewayTimeout,
		),
	}}
}

func (r *Remote) with(ctx context.Context) []remote.Option {
	return append([]remote.Option{remote.WithContext(ctx)}, r.opts...)
}

// Head implements Registry.
func (r *Remote) Head(ctx context.Context, ref name.Reference) (*v1.Descriptor, error) {
	return remote.Head(ref, r.with(ctx)...)
}

// Manifest implements Registry.
func (r *Remote) Manifest(ctx context.Context, ref name.Reference) ([]byte, error) {
	d, err := remote.Get(ref, r.with(ctx)...)
	if err != nil {
		return nil, err
	}
	return d.Manifest, nil
}

// Referrers implements Registry.
func (r *Remote) Referrers(ctx context.Context, d name.Digest) ([]v1.Descriptor, error) {
	idx, err := remote.Referrers(d, r.with(ctx)...)
	if err != nil {
		return nil, err
	}
	m, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	return m.Manifests, nil
}
