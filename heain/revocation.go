package heain

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/heainframework/heain-sdk/core"
)

// RevocationTTL is how long a certificate status from core is reused
// (core caches the Master's answer for the same time).
var RevocationTTL = 10 * time.Second

// RevocationStaleTTL (SDK 1.8, heain-core C38 / Steward case T9): while core
// cannot be reached, a non-formal endpoint may still serve a peer whose
// certificate core said was valid within this long. Formal endpoints never do
// (they fail closed, and their audit needs core anyway). 0 turns it off.
var RevocationStaleTTL = 5 * time.Minute

// ErrRevoked: the peer's app certificate is no longer valid (revoked,
// expired or past its probation) according to core.
var ErrRevoked = errors.New("certificate_revoked")

type certCache struct {
	mu sync.Mutex
	m  map[string]certStatus
}

type certStatus struct {
	valid bool
	at    time.Time
}

// checkPeer asks core whether an app certificate is still valid (GET
// /v1/app/certs/{serial}, core 1.3). Fail closed: if core cannot answer,
// the peer is refused. When core says it cannot check now (known:false,
// heain-core C13) the error matches core.ErrCertUnverifiable, not ErrRevoked.
func (a *App) checkPeer(ctx context.Context, cert *x509.Certificate) error {
	return a.checkPeerStale(ctx, cert, false)
}

// checkPeerStale is checkPeer; with stale, a last known valid status younger
// than RevocationStaleTTL is used when core cannot answer (not when it says
// revoked, nor when it says it cannot check: heain-core C13).
func (a *App) checkPeerStale(ctx context.Context, cert *x509.Certificate, stale bool) error {
	serial := cert.SerialNumber.String()
	a.certs.mu.Lock()
	if a.certs.m == nil {
		a.certs.m = map[string]certStatus{}
	}
	st, ok := a.certs.m[serial]
	a.certs.mu.Unlock()
	if !ok || time.Since(st.at) > RevocationTTL {
		var out struct {
			Valid bool  `json:"valid"`
			Known *bool `json:"known"` // heain-core C13; absent from an older core
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err := a.Core.Do(cctx, http.MethodGet, "/v1/app/certs/"+serial, nil, nil, &out)
		cancel()
		if err != nil {
			var ce *core.Error
			if stale && ok && st.valid && RevocationStaleTTL > 0 && time.Since(st.at) <= RevocationStaleTTL && !(errors.As(err, &ce) && ce.Status > 0 && ce.Status < 500) {
				return nil // core unreachable: the last known valid status, for a non-formal answer only
			}
			return fmt.Errorf("heain-sdk: certificate status of %s unavailable: %w", cert.Subject.CommonName, err)
		}
		if out.Known != nil && !*out.Known {
			// core cannot check it now (cut off from upward, nothing recent
			// known): refused, but as "unavailable", not "revoked"; not cached
			return fmt.Errorf("heain-sdk: certificate status of %s unavailable: %w", cert.Subject.CommonName, core.ErrCertUnverifiable)
		}
		st = certStatus{valid: out.Valid, at: time.Now()}
		a.certs.mu.Lock()
		a.certs.m[serial] = st
		a.certs.mu.Unlock()
	}
	if !st.valid {
		return fmt.Errorf("heain-sdk: %s (serial %s): %w", cert.Subject.CommonName, serial, ErrRevoked)
	}
	return nil
}
