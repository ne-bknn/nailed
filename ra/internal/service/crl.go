package service

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/port"
)

// CRL is the CRLService (PLAN.md §2, §4; docs/ATTESTATION.md §5): it pulls
// the CA's DER CRL on a timer, keeps the last good copy in memory and on
// disk, and serves it through the CRL controller. A fetch failure never
// degrades what is served: the last good CRL stays until a better one
// arrives. Construct by literal; the zero-valued internals are ready.
type CRL struct {
	CA port.CAGateway
	// Refresh is the poll interval (RA_CRL_REFRESH); zero means 10 minutes.
	Refresh time.Duration
	// CachePath is the last-good file (RA_CRL_CACHE_PATH); empty disables
	// disk caching.
	CachePath string
	Now       func() time.Time

	mu         sync.RWMutex
	der        []byte
	thisUpdate time.Time
	nextUpdate time.Time
	kick       chan struct{}
}

// DefaultCRLRefresh is the poll interval when none is configured.
const DefaultCRLRefresh = 10 * time.Minute

// cacheFileMode keeps the cached CRL private to the RA user; the file is
// public data but the directory is the RA's state directory.
const cacheFileMode = 0o600

// Current returns the served CRL and its thisUpdate; ok is false until one
// has been loaded (from disk or the CA).
func (s *CRL) Current() ([]byte, time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.der, s.thisUpdate, s.der != nil
}

// NextUpdate is the served CRL's nextUpdate (zero if none loaded), for
// cache-lifetime hints.
func (s *CRL) NextUpdate() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.nextUpdate
}

// LoadCache installs the last-good CRL from CachePath so the endpoint serves
// before the first CA round trip. A missing file or disabled cache is not an
// error; an unparsable file is (and is ignored by the caller at warn).
func (s *CRL) LoadCache() error {
	if s.CachePath == "" {
		return nil
	}
	der, err := os.ReadFile(filepath.Clean(s.CachePath))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("crl cache read: %w", err)
	}
	if err := s.install(der); err != nil {
		return fmt.Errorf("crl cache %s: %w", s.CachePath, err)
	}
	return nil
}

// RefreshNow fetches the CRL from the CA once and installs it; the error is
// the caller's to log. Used by the loop, the revocation hook and tests.
func (s *CRL) RefreshNow(ctx context.Context) error {
	return s.step(ctx)
}

// Kick requests an out-of-band refresh from the Run loop; it never blocks
// and is a no-op while no loop runs. Wired as Revocation.OnRevoked.
func (s *CRL) Kick() {
	select {
	case s.kickCh() <- struct{}{}:
	default:
	}
}

// Run polls the CA until ctx is done: once immediately, then every Refresh
// or on Kick. Failures are logged at warn and keep the last good CRL.
func (s *CRL) Run(ctx context.Context) error {
	refresh := s.Refresh
	if refresh <= 0 {
		refresh = DefaultCRLRefresh
	}
	s.logStep(ctx, s.step(ctx))
	ticker := time.NewTicker(refresh)
	defer ticker.Stop()
	kick := s.kickCh()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		case <-kick:
		}
		s.logStep(ctx, s.step(ctx))
	}
}

func (*CRL) logStep(ctx context.Context, err error) {
	if err != nil {
		slog.WarnContext(ctx, "crl refresh failed; serving last good", "err", err)
	}
}

// step is one fetch → validate → install → persist cycle, timer-free so the
// state machine is testable. On any failure the in-memory and on-disk copies
// are untouched.
func (s *CRL) step(ctx context.Context) error {
	der, err := s.CA.CRL(ctx)
	if err != nil {
		return fmt.Errorf("crl fetch: %w", err)
	}
	if err := s.install(der); err != nil {
		return err
	}
	return s.persist(der)
}

// install validates the DER and swaps it in. The CA is authoritative, so any
// well-formed CRL replaces the current one; a stale nextUpdate is only
// logged — serving a stale CRL still beats serving none.
func (s *CRL) install(der []byte) error {
	if len(der) == 0 {
		return errors.New("crl: empty document")
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return fmt.Errorf("crl: parse: %w", err)
	}
	if now := s.now(); !list.NextUpdate.IsZero() && list.NextUpdate.Before(now) {
		slog.Warn("crl from the CA is past its nextUpdate", "next_update", list.NextUpdate, "now", now)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.der = der
	s.thisUpdate = list.ThisUpdate
	s.nextUpdate = list.NextUpdate
	return nil
}

// persist writes the last-good copy atomically (temp file + rename) so a
// crash mid-write never leaves a truncated cache.
func (s *CRL) persist(der []byte) error {
	if s.CachePath == "" {
		return nil
	}
	path := filepath.Clean(s.CachePath)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("crl cache dir: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, der, cacheFileMode); err != nil {
		return fmt.Errorf("crl cache write: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("crl cache rename: %w", err)
	}
	return nil
}

func (s *CRL) kickCh() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kick == nil {
		s.kick = make(chan struct{}, 1)
	}
	return s.kick
}

func (s *CRL) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}
