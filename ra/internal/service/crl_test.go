package service

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hegel.dev/go/hegel"
)

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// crlMachine is the hegel state machine over CRL.step: the fake CA's next
// answer is drawn per rule, and the model tracks the last CRL the service
// should have accepted.
type crlMachine struct {
	t        *testing.T
	ca509    *testCA
	ca       *fakeCA
	svc      *CRL
	path     string
	lastGood []byte
	counter  int64
	// base is the ThisUpdate origin; each fresh CRL is one minute later so
	// "newest" is unambiguous.
	base time.Time
}

func (m *crlMachine) freshCRL(tc hegel.TestCase) []byte {
	m.counter++
	n := hegel.Draw(tc, hegel.Integers(0, 5))
	serials := make([]int64, 0, n)
	for i := range n {
		serials = append(serials, int64(1000+i)+m.counter)
	}
	return m.ca509.crl(m.t, m.counter, m.base.Add(time.Duration(m.counter)*time.Minute), serials...)
}

// RuleFresh: the CA answers with a new valid CRL, which must be adopted.
func (m *crlMachine) RuleFresh(tc hegel.TestCase) {
	der := m.freshCRL(tc)
	m.ca.set(der, nil)
	if err := m.svc.step(m.t.Context()); err != nil {
		m.t.Fatalf("step with a valid CRL failed: %v", err)
	}
	m.lastGood = der
}

// RuleFetchError: the CA is unreachable; nothing changes.
func (m *crlMachine) RuleFetchError(_ hegel.TestCase) {
	m.ca.set(nil, errors.New("openbao unreachable"))
	if err := m.svc.step(m.t.Context()); err == nil {
		m.t.Fatal("step with a failing CA reported success")
	}
}

// RuleGarbage: the CA answers with bytes that are not a CRL (or nothing).
func (m *crlMachine) RuleGarbage(tc hegel.TestCase) {
	der := hegel.Draw(tc, hegel.OneOf(
		hegel.Binary(0, 64),
		hegel.Map(hegel.Binary(1, 8), func(b []byte) []byte { return append([]byte{0x30, 0x03}, b...) }),
	))
	m.ca.set(der, nil)
	if err := m.svc.step(m.t.Context()); err == nil {
		m.t.Fatalf("step accepted a non-CRL of %d bytes", len(der))
	}
}

// RuleKick is a no-op when no loop runs; it must never block.
func (m *crlMachine) RuleKick(_ hegel.TestCase) {
	m.svc.Kick()
	m.svc.Kick()
}

// InvariantCurrentIsLastGood: Current serves exactly the last accepted CRL.
func (m *crlMachine) InvariantCurrentIsLastGood(_ hegel.TestCase) {
	der, thisUpdate, ok := m.svc.Current()
	if m.lastGood == nil {
		if ok {
			m.t.Fatal("Current reports a CRL before any was accepted")
		}
		return
	}
	if !ok || !bytes.Equal(der, m.lastGood) {
		m.t.Fatalf("Current (%d bytes, ok=%v) != last good (%d bytes)", len(der), ok, len(m.lastGood))
	}
	list, err := x509.ParseRevocationList(m.lastGood)
	if err != nil {
		m.t.Fatal(err)
	}
	if !thisUpdate.Equal(list.ThisUpdate) || !m.svc.NextUpdate().Equal(list.NextUpdate) {
		m.t.Fatalf("validity (%s, %s) != CRL (%s, %s)", thisUpdate, m.svc.NextUpdate(), list.ThisUpdate, list.NextUpdate)
	}
}

// InvariantDiskIsLastGood: the cache file holds the last accepted CRL, and
// nothing before the first.
func (m *crlMachine) InvariantDiskIsLastGood(_ hegel.TestCase) {
	onDisk, err := os.ReadFile(m.path)
	if m.lastGood == nil {
		if !errors.Is(err, os.ErrNotExist) {
			m.t.Fatalf("cache file exists before any CRL was accepted (err=%v)", err)
		}
		return
	}
	if err != nil {
		m.t.Fatal(err)
	}
	if !bytes.Equal(onDisk, m.lastGood) {
		m.t.Fatalf("cache file (%d bytes) != last good (%d bytes)", len(onDisk), len(m.lastGood))
	}
	if _, err := os.Stat(m.path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		m.t.Fatal("temp file left behind")
	}
}

// InvariantFreshInstanceLoadsCache: a restart on the same path starts from
// the last accepted CRL.
func (m *crlMachine) InvariantFreshInstanceLoadsCache(_ hegel.TestCase) {
	restarted := &CRL{CA: m.ca, CachePath: m.path}
	if err := restarted.LoadCache(); err != nil {
		m.t.Fatalf("LoadCache after restart: %v", err)
	}
	der, _, ok := restarted.Current()
	if m.lastGood == nil {
		if ok {
			m.t.Fatal("restart found a CRL before any was accepted")
		}
		return
	}
	if !ok || !bytes.Equal(der, m.lastGood) {
		m.t.Fatal("restart did not start from the last good CRL")
	}
}

func TestCRLStateMachine(t *testing.T) {
	ca509 := newTestCA(t)
	dir := t.TempDir()
	base := time.Date(2026, 9, 7, 0, 0, 0, 0, time.UTC)
	hegel.Test(t, func(ht *hegel.T) {
		path := filepath.Join(dir, "crl.der")
		_ = os.Remove(path)
		_ = os.Remove(path + ".tmp")
		m := &crlMachine{
			t:     t,
			ca509: ca509,
			ca:    &fakeCA{crlErr: errors.New("no answer scripted")},
			path:  path,
			base:  base,
		}
		m.svc = &CRL{CA: m.ca, CachePath: path, Now: func() time.Time { return base }}
		hegel.RunStateful(ht, m)
	}, hegel.WithTestCases(40), hegel.WithStatefulStepCount(25))
}

func TestCRLLoadCache(t *testing.T) {
	ca := newTestCA(t)
	path := filepath.Join(t.TempDir(), "sub", "crl.der")

	t.Run("missing file is fine", func(t *testing.T) {
		svc := &CRL{CachePath: path}
		if err := svc.LoadCache(); err != nil {
			t.Fatal(err)
		}
		if _, _, ok := svc.Current(); ok {
			t.Fatal("Current ok without a cache")
		}
	})
	t.Run("disabled cache writes nothing", func(t *testing.T) {
		fake := &fakeCA{crlDER: ca.crl(t, 1, time.Now(), 5)}
		svc := &CRL{CA: fake}
		if err := svc.RefreshNow(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, _, ok := svc.Current(); !ok {
			t.Fatal("refresh did not install the CRL")
		}
	})
	t.Run("persist creates the directory and a restart reads it", func(t *testing.T) {
		der := ca.crl(t, 2, time.Now(), 6, 7)
		svc := &CRL{CA: &fakeCA{crlDER: der}, CachePath: path}
		if err := svc.RefreshNow(t.Context()); err != nil {
			t.Fatal(err)
		}
		again := &CRL{CA: &fakeCA{crlErr: errors.New("down")}, CachePath: path}
		if err := again.LoadCache(); err != nil {
			t.Fatal(err)
		}
		got, _, ok := again.Current()
		if !ok || !bytes.Equal(got, der) {
			t.Fatal("restart did not serve the cached CRL")
		}
		if err := again.RefreshNow(t.Context()); err == nil {
			t.Fatal("refresh against a failing CA succeeded")
		}
		if got, _, _ := again.Current(); !bytes.Equal(got, der) {
			t.Fatal("failed refresh replaced the cached CRL")
		}
	})
	t.Run("garbage cache is reported and ignored", func(t *testing.T) {
		if err := os.WriteFile(path, []byte("not a crl"), 0o600); err != nil {
			t.Fatal(err)
		}
		svc := &CRL{CachePath: path}
		if err := svc.LoadCache(); err == nil {
			t.Fatal("garbage cache loaded without error")
		}
		if _, _, ok := svc.Current(); ok {
			t.Fatal("garbage cache installed")
		}
	})
}

// TestCRLRunLoop: Run fetches immediately, refreshes on Kick, and stops on
// context cancellation.
func TestCRLRunLoop(t *testing.T) {
	ca := newTestCA(t)
	first := ca.crl(t, 1, time.Now(), 1)
	second := ca.crl(t, 2, time.Now().Add(time.Minute), 1, 2)
	fake := &fakeCA{crlDER: first}
	svc := &CRL{CA: fake, Refresh: time.Hour}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()

	waitFor := func(want []byte) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if got, _, ok := svc.Current(); ok && bytes.Equal(got, want) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("CRL not served in time")
	}
	waitFor(first)
	fake.set(second, nil)
	svc.Kick()
	waitFor(second)

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop on cancel")
	}
}
