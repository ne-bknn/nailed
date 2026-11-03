// Package app composes the RA (PLAN.md §4): repos → services → controllers
// into one http.Handler. Both cmd/ra and the e2e test build the same app.
package app

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"

	"github.com/ne-bknn/nailed/ra/internal/adapter/postgres"
	"github.com/ne-bknn/nailed/ra/internal/controller/acmeapi"
	"github.com/ne-bknn/nailed/ra/internal/controller/crlapi"
	"github.com/ne-bknn/nailed/ra/internal/controller/portalapi"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
)

// Config carries composition-time settings; zero durations get defaults.
type Config struct {
	ControlURL, GatewayID, RAID string
	// ExternalURL is the public base URL, no trailing slash.
	ExternalURL string
	// OIDCIssuer/OIDCClientID are advertised to agents at /portal/config.
	OIDCIssuer   string
	OIDCClientID string
	EABTTL       time.Duration
	NonceTTL     time.Duration
	OrderTTL     time.Duration
	// CRLRefresh / CRLCachePath configure the CRL cache (docs/ATTESTATION.md
	// §5); an empty path disables disk caching. ARIExplanationURL is the
	// optional RFC 9773 explanationURL.
	CRLRefresh        time.Duration
	CRLCachePath      string
	ARIExplanationURL string
	// AppleAppID/AppleDevelopment configure App Attest verification
	// (docs/ATTESTATION.md §6).
	AppleAppID       string
	AppleDevelopment bool
}

// Deps are the outbound adapters the app runs on.
type Deps struct {
	Authority port.EnrollmentAuthority
	Pool      *pgxpool.Pool
	CA        port.CAGateway
	Verifier  port.IdentityVerifier
	// Validator decides device-attest-01 challenges. Nil selects the strict
	// service.Attestation over TrustStore; the stub is passed explicitly
	// (RA_ATTESTATION=stub).
	Validator  port.ChallengeValidator
	TrustStore port.AttestTrustStore
	Now        func() time.Time
	Management port.Management
}

// App is the composed RA: one mux carrying the ACME, portal and CRL routes,
// plus the CRL refresh loop (Run).
type App struct {
	mux        *http.ServeMux
	crl        *service.CRL
	management *service.ManagementLinks
}

// Defaults for zero Config durations. The EAB and nonce windows are short by
// design (PLAN.md §9); an order outlives one enrollment attempt.
const (
	defaultEABTTL   = 10 * time.Minute
	defaultNonceTTL = 5 * time.Minute
	defaultOrderTTL = time.Hour
)

// New wires the full RA request path.
func New(cfg Config, deps Deps) *App {
	applyDefaults(&cfg, &deps)
	repos := postgres.NewRepos(deps.Pool)
	policy := service.DefaultPolicy()
	var links *service.ManagementLinks
	if deps.Management != nil {
		links = &service.ManagementLinks{
			Remote:  deps.Management,
			Repo:    postgres.ManagementRepo{Pool: deps.Pool},
			Devices: repos.Devices,
		}
	}

	binding := &service.AccountBinding{
		Authority: deps.Authority,
		EABs:      repos.EABs,
		Accounts:  repos.Accounts,
		EABTTL:    cfg.EABTTL,
		Now:       deps.Now,
	}
	validator := newValidator(cfg, deps, repos)
	// Only the stub records no attested key; finalize must not demand one
	// then (and must always demand one otherwise).
	_, stub := validator.(service.StubChallengeValidator)
	enroll := &service.Enrollment{
		Authority:          deps.Authority,
		Orders:             repos.Orders,
		Authzs:             repos.Authzs,
		Challenges:         repos.Challenges,
		Certs:              repos.Certificates,
		CA:                 deps.CA,
		Validator:          validator,
		Policy:             policy,
		Now:                deps.Now,
		AllowUnattestedKey: stub,
		Management:         links,
	}
	registration := &service.TPMRegistration{
		Trust:         deps.TrustStore,
		Devices:       repos.Devices,
		Registrations: repos.Registrations,
		Now:           deps.Now,
	}
	acmeSvc := &service.ACME{
		Authority:  deps.Authority,
		Nonces:     repos.Nonces,
		Accounts:   repos.Accounts,
		Orders:     repos.Orders,
		Authzs:     repos.Authzs,
		Challenges: repos.Challenges,
		NonceTTL:   cfg.NonceTTL,
		OrderTTL:   cfg.OrderTTL,
		Now:        deps.Now,
	}
	lc := newLifecycle(cfg, deps, repos)
	lc.revocation.Management = links

	verifier := deps.Verifier
	if deps.Management != nil {
		verifier = service.ProfileVerifier{Verifier: verifier, Management: deps.Management}
	}
	mux := http.NewServeMux()
	(&acmeapi.Handler{
		ACME:              acmeSvc,
		Binding:           binding,
		Enroll:            enroll,
		CA:                deps.CA,
		ExternalURL:       cfg.ExternalURL,
		Revoke:            lc.revocation,
		ARI:               lc.renewal,
		ARIExplanationURL: cfg.ARIExplanationURL,
	}).Register(mux)
	(&portalapi.Handler{
		ControlURL: cfg.ControlURL, GatewayID: cfg.GatewayID, RAID: cfg.RAID,
		Verifier:     verifier,
		Binding:      binding,
		ExternalURL:  cfg.ExternalURL,
		OIDCIssuer:   cfg.OIDCIssuer,
		OIDCClientID: cfg.OIDCClientID,
		Certificates: lc.certificates,
		Revoke:       lc.revocation,
		Registration: registration,
	}).Register(mux)
	(&crlapi.Handler{CRL: lc.crl, MaxAge: cfg.CRLRefresh, Now: deps.Now}).Register(mux)

	return &App{mux: mux, crl: lc.crl, management: links}
}

// applyDefaults fills zero Config/Deps values (the short EAB/nonce windows of
// PLAN.md §9, an order that outlives one attempt, the CRL refresh period).
func applyDefaults(cfg *Config, deps *Deps) {
	if cfg.EABTTL == 0 {
		cfg.EABTTL = defaultEABTTL
	}
	if cfg.NonceTTL == 0 {
		cfg.NonceTTL = defaultNonceTTL
	}
	if cfg.OrderTTL == 0 {
		cfg.OrderTTL = defaultOrderTTL
	}
	if cfg.CRLRefresh == 0 {
		cfg.CRLRefresh = service.DefaultCRLRefresh
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
}

// newValidator returns the injected challenge validator (the stub in lab
// mode) or the strict attestation verifier (docs/ATTESTATION.md §1).
func newValidator(cfg Config, deps Deps, repos *postgres.Repos) port.ChallengeValidator {
	if deps.Validator != nil {
		return deps.Validator
	}
	return &service.Attestation{
		Trust:            deps.TrustStore,
		Devices:          repos.Devices,
		AppleAppID:       cfg.AppleAppID,
		AppleDevelopment: cfg.AppleDevelopment,
		Now:              deps.Now,
	}
}

// lifecycle is the Phase 3 service set (docs/ATTESTATION.md §5).
type lifecycle struct {
	crl          *service.CRL
	revocation   *service.Revocation
	renewal      *service.RenewalInfo
	certificates *service.Certificates
}

// newLifecycle wires the CRL cache (loading the last-good copy from disk so
// the CRLDP serves before the first CA fetch), revocation (which kicks the
// cache), ARI and "my certificates".
func newLifecycle(cfg Config, deps Deps, repos *postgres.Repos) lifecycle {
	crl := &service.CRL{
		CA:        deps.CA,
		Refresh:   cfg.CRLRefresh,
		CachePath: cfg.CRLCachePath,
		Now:       deps.Now,
	}
	if err := crl.LoadCache(); err != nil {
		slog.Warn("crl cache not loaded; serving after the first CA fetch", "path", cfg.CRLCachePath, "err", err)
	}
	return lifecycle{
		crl: crl,
		revocation: &service.Revocation{
			Certs:        repos.Certificates,
			Accounts:     repos.Accounts,
			DeviceOwners: repos.Certificates,
			CA:           deps.CA,
			Now:          deps.Now,
			OnRevoked:    crl.Kick,
		},
		renewal:      &service.RenewalInfo{Certs: repos.Certificates, Now: deps.Now},
		certificates: &service.Certificates{Certs: repos.Certificates},
	}
}

// Handler returns the composed HTTP handler.
func (a *App) Handler() http.Handler { return a.mux }

// Run drives CRL refresh and certificate publication until ctx is done.
// Wait for both workers before the caller may close their database pool.
func (a *App) Run(ctx context.Context) error {
	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error { return a.crl.Run(ctx) })
	if a.management != nil {
		group.Go(func() error { return a.management.Run(ctx) })
	}
	return group.Wait()
}

// RefreshCRL fetches the CRL from the CA once (the loop's single step).
func (a *App) RefreshCRL(ctx context.Context) error {
	return a.crl.RefreshNow(ctx)
}
