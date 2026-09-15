package service

import (
	"time"

	"github.com/ne-bknn/nailed/ra/internal/domain"
)

// Policy maps a tier to its issuance profile and owns subject derivation from
// the verified identity (PLAN.md §4, §9). The CA role is the backstop; this is
// the decision.
type Policy struct {
	Tiers map[domain.Tier]domain.Policy
}

// Certificate validity per tier: one month for tier 1, three for tier 2.
// Must not exceed max_ttl on the matching OpenBao role (PLAN.md §7).
const (
	tier1CertTTL = 30 * 24 * time.Hour
	tier2CertTTL = 90 * 24 * time.Hour
)

// DefaultPolicy carries the Phase 1 profiles. The policy OIDs are placeholders
// until real assignments are decided (PLAN.md §11); they must match the OIDs
// configured on the OpenBao roles.
func DefaultPolicy() *Policy {
	return &Policy{Tiers: map[domain.Tier]domain.Policy{
		domain.Tier1: {
			Tier:            domain.Tier1,
			CARole:          "tier1",
			PolicyOID:       "1.3.6.1.4.1.64266.1.1",
			TTL:             tier1CertTTL,
			ExtKeyUsageOIDs: []string{"1.3.6.1.5.5.7.3.2"},
		},
		domain.Tier2: {
			Tier:            domain.Tier2,
			CARole:          "tier2",
			PolicyOID:       "1.3.6.1.4.1.64266.1.2",
			TTL:             tier2CertTTL,
			ExtKeyUsageOIDs: []string{"1.3.6.1.5.5.7.3.2"},
		},
	}}
}

// For returns the profile for a tier.
func (p *Policy) For(tier domain.Tier) (domain.Policy, error) {
	pol, ok := p.Tiers[tier]
	if !ok {
		return domain.Policy{}, domain.ErrTierMismatch
	}
	return pol, nil
}

// SubjectCN derives the certificate CN from the bound identity — never from
// client input (PLAN.md §9).
func (*Policy) SubjectCN(acc domain.Account) string {
	return acc.Subject
}
