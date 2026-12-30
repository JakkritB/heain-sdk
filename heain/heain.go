// Package heain is the entry point of heain-sdk: an app calls Start with
// its manifest and certificate, and gets a registered, heart-beating
// connection to the heain-core on its node.
//
//	app, err := heain.Start(ctx, heain.Options{ManifestPath: "heain-app.yaml", InstanceID: "a1", Core: cfg})
//	if err != nil { log.Fatal(err) }   // an invalid manifest never starts
//	defer app.Close(context.Background())
package heain

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/heainframework/heain-sdk/core"
	"github.com/heainframework/heain-sdk/manifest"
)

// SDK identity, checked against the manifest's app.sdk.
const (
	SDKName    = "heain-sdk-go"
	SDKVersion = "1.10.0"
	// AgentName is heain-agent, the sidecar that runs this SDK for an app
	// in another language (Step 5, 2026-10-08): its manifests name it.
	AgentName    = "heain-agent"
	AgentVersion = "1.4.0"
)

// checkSDK accepts a manifest whose app.sdk names this SDK or heain-agent.
func checkSDK(m manifest.Manifest) error {
	if m.App.SDK.Name == AgentName {
		return manifest.CheckSDK(m, AgentName, AgentVersion)
	}
	return manifest.CheckSDK(m, SDKName, SDKVersion)
}

// Options configure Start.
type Options struct {
	ManifestPath string
	InstanceID   string
	// EndpointBase is this instance's https base for direct capabilities
	// (empty for job-only apps).
	EndpointBase string
	Core         core.Config
	// StateDir holds the SDK's small durable state (the journal's app_seq
	// counter). Default: the directory of Core.KeyFile.
	StateDir string
	// ModePoll is how often the node's mode (normal/standalone) is read
	// from core (default 5 s; < 0 disables, then Mode is read on demand only).
	ModePoll time.Duration
	// Logf receives the SDK's own log lines (default log.Printf).
	Logf func(format string, a ...any)
}

// App is a running, registered app instance.
type App struct {
	Manifest manifest.Manifest
	Core     *core.Client
	Instance string

	mu      sync.Mutex
	dk      dataKeys
	reg     core.Registration
	opts    Options
	pair    tls.Certificate
	key     crypto.PrivateKey
	disco   discoCache
	clients sync.Map // app instance -> *http.Client (appClient)
	stop    chan struct{}
	done    chan struct{}
	logf    func(string, ...any)
	closed  bool

	safetyFile string // C2: what core said about safety duties, kept for a restart

	modeMu   sync.Mutex
	mode     Mode
	modeAt   time.Time
	modeSubs []func(old, cur Mode)
	modeDone chan struct{}
	seqMu    sync.Mutex // journal app_seq counter
	certs    certCache  // peer certificate status (revocation.go)
	issuers  issuerCache
}

// ErrIdentity is returned when the certificate's CN is not <app-id>.<instance-id>.
var ErrIdentity = errors.New("identity_mismatch")

// Start loads and validates the manifest (an invalid one never starts, spec
// 01 §4), checks the certificate identity, checks that the core serves the
// manifest's API, registers, and keeps the registration alive.
func Start(ctx context.Context, o Options) (*App, error) {
	logf := o.Logf
	if logf == nil {
		logf = log.Printf
	}
	m, err := manifest.Load(o.ManifestPath)
	if err != nil {
		return nil, err
	}
	if err := manifest.Validate(m); err != nil {
		return nil, err
	}
	if err := checkSDK(m); err != nil {
		return nil, err
	}
	if o.InstanceID == "" {
		return nil, fmt.Errorf("heain-sdk: InstanceID is required")
	}
	want := m.App.ID + "." + o.InstanceID
	cn, err := certCN(o.Core.CertFile)
	if err != nil {
		return nil, err
	}
	if cn != want {
		return nil, fmt.Errorf("%w: certificate CN is %q, the manifest and instance need %q", ErrIdentity, cn, want)
	}
	c, err := core.New(o.Core)
	if err != nil {
		return nil, err
	}
	c.OnExpiredCore = func(at time.Time) {
		logf("heain-sdk: core %s's certificate expired at %s; accepted for this app's safety duties (heain-core C2: the zone is cut off; security.safety_expired_max %s)",
			o.Core.NodeID, at.UTC().Format(time.RFC3339), c.ExpiredTolerance())
	}
	safetyFile := filepath.Join(stateDirOf(o), fmt.Sprintf(".heain-%s.%s.safety", m.App.ID, o.InstanceID))
	loadSafety(c, safetyFile, o.Core.NodeID) // a restart while cut off: what core said last
	info, err := c.Info(ctx)
	if err != nil {
		return nil, fmt.Errorf("heain-sdk: core unreachable: %w", err)
	}
	served := false
	for _, v := range info.APIVersions {
		if v == m.App.API {
			served = true
		}
	}
	if !served {
		return nil, &manifest.ValidationError{Code: manifest.CodeAPIUnsupported, Reasons: []string{fmt.Sprintf("core %s serves %v, the manifest targets %s", info.CoreVersion, info.APIVersions, m.App.API)}}
	}
	pair, err := tls.LoadX509KeyPair(o.Core.CertFile, o.Core.KeyFile)
	if err != nil {
		return nil, err
	}
	reg, err := c.Register(ctx, m, o.InstanceID, o.EndpointBase)
	if err != nil {
		return nil, err
	}
	a := &App{Manifest: m, Core: c, Instance: o.InstanceID, reg: reg, stop: make(chan struct{}), done: make(chan struct{}), logf: logf,
		opts: o, pair: pair, key: pair.PrivateKey, safetyFile: safetyFile}
	a.applySafety(reg.Safety)
	logf("heain-sdk: %s registered with core %s (%s), status %s", want, info.NodeID, info.CoreVersion, reg.Status)
	a.mode = Mode{Mode: ModeNormal}
	if info.Mode != "" {
		a.mode.Mode = info.Mode
	}
	a.modeDone = make(chan struct{})
	go a.heartbeat()
	go a.watchMode()
	return a, nil
}

func certCN(certFile string) (string, error) {
	raw, err := os.ReadFile(certFile)
	if err != nil {
		return "", fmt.Errorf("heain-sdk: reading certificate: %w", err)
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		return "", fmt.Errorf("heain-sdk: %s holds no PEM certificate", certFile)
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return "", err
	}
	return cert.Subject.CommonName, nil
}

// Status is the registration status as last seen (active, pending_approval, ...).
func (a *App) Status() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reg.Status
}

// Registration is the last registration answer.
func (a *App) Registration() core.Registration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reg
}

// WaitActive blocks until the registration is active (an Approver may first
// have to admit a new app or version) or ctx ends.
func (a *App) WaitActive(ctx context.Context) error {
	for {
		if a.Status() == "active" {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("heain-sdk: registration still %s: %w", a.Status(), ctx.Err())
		case <-time.After(time.Second):
			if r, err := a.Core.Heartbeat(ctx); err == nil {
				a.mu.Lock()
				a.reg.Status = r.Status
				a.mu.Unlock()
				a.applySafety(r.Safety)
			}
		}
	}
}

func (a *App) heartbeat() {
	defer close(a.done)
	for {
		every := time.Duration(a.Registration().HeartbeatIntervalS) * time.Second
		if every <= 0 {
			every = 10 * time.Second
		}
		select {
		case <-a.stop:
			return
		case <-time.After(every):
		}
		ctx, cancel := context.WithTimeout(context.Background(), every)
		r, err := a.Core.Heartbeat(ctx)
		cancel()
		if err != nil {
			a.logf("heain-sdk: heartbeat failed: %v", err)
			continue
		}
		a.mu.Lock()
		a.reg.Status = r.Status
		a.mu.Unlock()
		a.applySafety(r.Safety)
	}
}

// ---- heain-core C2: core's certificate expired while its zone is cut off ----

func stateDirOf(o Options) string {
	if o.StateDir != "" {
		return o.StateDir
	}
	return filepath.Dir(o.Core.KeyFile)
}

type safetyState struct {
	Core         string    `json:"core"`
	ExpiredMaxS  int       `json:"expired_max_s"`
	Capabilities []string  `json:"capabilities"`
	At           time.Time `json:"at"`
}

// loadSafety applies what core said last (kept in the state directory), so
// an app restarted while core's certificate is expired can reach it again.
func loadSafety(c *core.Client, path, coreID string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var st safetyState
	if json.Unmarshal(raw, &st) == nil && st.Core == coreID && st.ExpiredMaxS > 0 && len(st.Capabilities) > 0 {
		c.SetExpiredTolerance(time.Duration(st.ExpiredMaxS) * time.Second)
	}
}

// applySafety takes core's answer: the tolerance for core's expired
// certificate (only an app with a safety capability is given one), kept for
// a restart; none = never accept an expired certificate.
func (a *App) applySafety(sf *core.Safety) {
	var d time.Duration
	if sf != nil && sf.ExpiredMaxS > 0 && len(sf.Capabilities) > 0 {
		d = time.Duration(sf.ExpiredMaxS) * time.Second
	}
	if old := a.Core.ExpiredTolerance(); old != d {
		if d > 0 {
			a.logf("heain-sdk: core accepts %v as safety duties: its certificate may be accepted up to %s after it expires (heain-core C2)", sf.Capabilities, d)
		}
	}
	a.Core.SetExpiredTolerance(d)
	a.mu.Lock()
	a.reg.Safety = sf
	a.mu.Unlock()
	if a.safetyFile == "" {
		return
	}
	if d <= 0 {
		_ = os.Remove(a.safetyFile)
		return
	}
	raw, _ := json.Marshal(safetyState{Core: a.opts.Core.NodeID, ExpiredMaxS: sf.ExpiredMaxS, Capabilities: sf.Capabilities, At: time.Now().UTC()})
	if cur, err := os.ReadFile(a.safetyFile); err == nil && sameSafety(cur, raw) {
		return
	}
	tmp := a.safetyFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, a.safetyFile)
	}
}

func sameSafety(a, b []byte) bool {
	var x, y safetyState
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return x.Core == y.Core && x.ExpiredMaxS == y.ExpiredMaxS && fmt.Sprint(x.Capabilities) == fmt.Sprint(y.Capabilities)
}

// CoreExpiredTolerance is how long after it expired core's certificate (or
// one of core's signing certificates) this app accepts it (heain-core C2);
// 0 = never.
func (a *App) CoreExpiredTolerance() time.Duration { return a.Core.ExpiredTolerance() }

// Close stops the heartbeat and deregisters (graceful leave).
func (a *App) Close(ctx context.Context) error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	a.closed = true
	a.mu.Unlock()
	close(a.stop)
	<-a.done
	<-a.modeDone
	return a.Core.Deregister(ctx)
}
