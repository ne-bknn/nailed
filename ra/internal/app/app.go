// Package app composes the RA (PLAN.md §4): repos → services → controllers
// into one http.Handler. Both cmd/ra and the e2e test build the same app.
package app

import (
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ne-bknn/nailed/ra/internal/adapter/postgres"
	"github.com/ne-bknn/nailed/ra/internal/controller/acmeapi"
	"github.com/ne-bknn/nailed/ra/internal/controller/portalapi"
	"github.com/ne-bknn/nailed/ra/internal/port"
	"github.com/ne-bknn/nailed/ra/internal/service"
)

// Config carries composition-time settings; zero durations get defaults.
type Config struct {
	// ExternalURL is the public base URL, no trailing slash.
	ExternalURL string
	// OIDCIssuer/OIDCClientID are advertised to agents at /portal/config.
	OIDCIssuer   string
	OIDCClientID string
	EABTTL       time.Duration
	NonceTTL     time.Duration
	OrderTTL     time.Duration
	// AppleAppID/AppleDevelopment configure App Attest verification
	// (docs/ATTESTATION.md §6).
	AppleAppID       string
	AppleDevelopment bool
}

// Deps are the outbound adapters the app runs on.
type Deps struct {
	Pool     *pgxpool.Pool
	CA       port.CAGateway
	Verifier port.IdentityVerifier
	// Validator decides device-attest-01 challenges. Nil selects the strict
	// service.Attestation over TrustStore; the stub is passed explicitly
	// (RA_ATTESTATION=stub).
	Validator  port.ChallengeValidator
	TrustStore port.AttestTrustStore
	Now        func() time.Time
}

// App is the composed RA: one mux carrying the ACME and portal routes.
type App struct {
	mux *http.ServeMux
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
	if cfg.EABTTL == 0 {
		cfg.EABTTL = defaultEABTTL
	}
	if cfg.NonceTTL == 0 {
		cfg.NonceTTL = defaultNonceTTL
	}
	if cfg.OrderTTL == 0 {
		cfg.OrderTTL = defaultOrderTTL
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}

	repos := postgres.NewRepos(deps.Pool)
	policy := service.DefaultPolicy()

	binding := &service.AccountBinding{
		EABs:     repos.EABs,
		Accounts: repos.Accounts,
		EABTTL:   cfg.EABTTL,
		Now:      deps.Now,
	}
	validator := deps.Validator
	if validator == nil {
		validator = &service.Attestation{
			Trust:            deps.TrustStore,
			Devices:          repos.Devices,
			AppleAppID:       cfg.AppleAppID,
			AppleDevelopment: cfg.AppleDevelopment,
			Now:              deps.Now,
		}
	}
	// Only the stub records no attested key; finalize must not demand one
	// then (and must always demand one otherwise).
	_, stub := validator.(service.StubChallengeValidator)
	enroll := &service.Enrollment{
		Orders:             repos.Orders,
		Authzs:             repos.Authzs,
		Challenges:         repos.Challenges,
		Certs:              repos.Certificates,
		CA:                 deps.CA,
		Validator:          validator,
		Policy:             policy,
		Now:                deps.Now,
		AllowUnattestedKey: stub,
	}
	registration := &service.TPMRegistration{
		Trust:         deps.TrustStore,
		Devices:       repos.Devices,
		Registrations: repos.Registrations,
		Now:           deps.Now,
	}
	acmeSvc := &service.ACME{
		Nonces:     repos.Nonces,
		Accounts:   repos.Accounts,
		Orders:     repos.Orders,
		Authzs:     repos.Authzs,
		Challenges: repos.Challenges,
		NonceTTL:   cfg.NonceTTL,
		OrderTTL:   cfg.OrderTTL,
		Now:        deps.Now,
	}

	mux := http.NewServeMux()
	(&acmeapi.Handler{
		ACME:        acmeSvc,
		Binding:     binding,
		Enroll:      enroll,
		CA:          deps.CA,
		ExternalURL: cfg.ExternalURL,
	}).Register(mux)
	(&portalapi.Handler{
		Verifier:     deps.Verifier,
		Binding:      binding,
		ExternalURL:  cfg.ExternalURL,
		OIDCIssuer:   cfg.OIDCIssuer,
		OIDCClientID: cfg.OIDCClientID,
		Registration: registration,
	}).Register(mux)

	return &App{mux: mux}
}

// Handler returns the composed HTTP handler.
func (a *App) Handler() http.Handler { return a.mux }
