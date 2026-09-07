package service_test

import (
	"errors"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/service"
)

// newOrder accepts exactly the hardware-module values the shared codec
// accepts (draft §4.1 grammar, docs/ATTESTATION.md §2) and rejects every
// other as ErrBadIdentifiers → ACME malformed.
func TestNewOrderIdentifierGrammar(t *testing.T) {
	svc := &service.ACME{
		Orders:     &fakeOrders{m: map[string]domain.Order{}},
		Authzs:     &fakeAuthzs{m: map[string]domain.Authorization{}},
		Challenges: &fakeChallenges{m: map[string]domain.Challenge{}},
		NonceTTL:   time.Minute,
		OrderTTL:   time.Hour,
		Now:        time.Now,
	}
	acc := domain.Account{ID: "acct", Subject: "alice", Thumbprint: "tp", Tier: domain.Tier1, Status: domain.AccountValid}
	ctx := t.Context()

	hegel.Test(t, func(ht *hegel.T) {
		value := hegel.Draw(ht, hegel.OneOf(
			hegel.Text().MaxSize(64),
			// Mostly-valid shapes: serial, optional slash and an OID-ish tail.
			hegel.FromRegex(`[^/]{1,16}(/[0-9]{1,3}(\.[0-9]{1,4}){0,5})?`, true),
			hegel.FromRegex(`[0-9a-f]{64}/(1\.3\.6\.1\.4\.1\.64266\.2\.[12]|[0-2]\.[0-9]{1,2}(\.[0-9]+)*)`, true),
			hegel.FromRegex(`[^/]*/[^/]*/?[^/]*`, true),
		))
		_, parseErr := attobj.ParseHardwareModule(value)
		_, _, _, err := svc.NewOrder(ctx, acc, []domain.Identifier{{Type: domain.IdentifierHardwareModule, Value: value}})
		switch {
		case parseErr == nil && err != nil:
			ht.Fatalf("codec accepts %q but newOrder rejects: %v", value, err)
		case parseErr != nil && err == nil:
			ht.Fatalf("codec rejects %q (%v) but newOrder accepts", value, parseErr)
		case err != nil && !errors.Is(err, service.ErrBadIdentifiers):
			ht.Fatalf("%q: err = %v, want ErrBadIdentifiers", value, err)
		}
	}, hegel.WithTestCases(300))
}
