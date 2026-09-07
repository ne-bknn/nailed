package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/enroll"
	"github.com/ne-bknn/nailed/linux/identity"
)

// TestUnitFilesMatchContrib keeps the embedded units and the packager
// copies in linux/contrib/systemd identical.
func TestUnitFilesMatchContrib(t *testing.T) {
	for name, want := range map[string]string{renewServiceUnit: renewService, renewTimerUnit: renewTimer} {
		got, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", "contrib", "systemd", name)))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s differs between cmd/nailed and contrib/systemd", name)
		}
	}
	for _, must := range []string{"OnCalendar=hourly", "RandomizedDelaySec=15m", "Persistent=true"} {
		if !strings.Contains(renewTimer, must) {
			t.Errorf("timer lacks %q", must)
		}
	}
	if !strings.Contains(renewService, "ExecStart=%h/.local/bin/nailed renew -if-needed") {
		t.Error("service does not run nailed renew -if-needed")
	}
}

// TestDueVerdict: the CLI's wiring of enroll.NeedsRenewal plus the -before
// override — due exactly when the rule says so or less than -before remains.
func TestDueVerdict(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	hegel.Test(t, func(ht *hegel.T) {
		notBefore := base.Add(time.Duration(hegel.Draw(ht, hegel.Integers[int64](-1000, 1000))) * time.Hour)
		validity := time.Duration(hegel.Draw(ht, hegel.Integers[int64](1, 2000))) * time.Hour
		notAfter := notBefore.Add(validity)
		now := base.Add(time.Duration(hegel.Draw(ht, hegel.Integers[int64](-1000, 3000))) * time.Hour)
		before := time.Duration(hegel.Draw(ht, hegel.Integers[int64](0, 500))) * time.Hour
		var window *enroll.RenewalWindow
		if hegel.Draw(ht, hegel.Booleans()) {
			start := base.Add(time.Duration(hegel.Draw(ht, hegel.Integers[int64](-1000, 3000))) * time.Hour)
			window = &enroll.RenewalWindow{Start: start, End: start.Add(time.Hour)}
		}
		due, why := dueVerdict(now, notBefore, notAfter, window, before, "src")
		rule := enroll.NeedsRenewal(now, notBefore, notAfter, window)
		byDeadline := before > 0 && notAfter.Sub(now) < before
		if due != (rule || byDeadline) {
			ht.Fatalf("due=%v rule=%v deadline=%v (%s)", due, rule, byDeadline, why)
		}
		if why == "" {
			ht.Fatal("empty explanation")
		}
	})
}

func TestAccountMatches(t *testing.T) {
	a := identity.Account{URL: "https://ra.test/acme/tier1/acct/1", Directory: "https://ra.test/acme/tier1/directory", Tier: "tier1"}
	if !accountMatches(a, "https://ra.test", "tier1") {
		t.Fatal("matching account rejected")
	}
	if accountMatches(a, "https://ra.test", "tier2") {
		t.Fatal("other tier accepted")
	}
	if accountMatches(a, "https://other.test", "tier1") {
		t.Fatal("other RA accepted")
	}
	if accountMatches(identity.Account{Tier: "tier1", Directory: "https://ra.test/x"}, "https://ra.test", "tier1") {
		t.Fatal("account without URL accepted")
	}
}
