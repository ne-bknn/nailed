package domain

import "time"

// EABCredential is the SSO→ACME bridge (PLAN.md §2, §8). After OIDC the RA mints
// one scoped to subject + tier; nailed presents it as the External Account
// Binding JWS at newAccount (RFC 8555 §7.3.4). It is opaque, short-TTL, and
// single-use for account creation.
type EABCredential struct {
	// KeyID is the EAB "kid": the lookup handle presented in the JWS header.
	KeyID string
	// HMACKey is the symmetric secret keying the EAB MAC. Never leaves the RA
	// except once to the authenticated portal client that minted it.
	HMACKey []byte
	// Subject binds the credential to the SSO identity it was minted for.
	Subject string
	// Tier is the assurance tier the resulting account inherits.
	Tier Tier

	ExpiresAt time.Time
	// ConsumedAt is set when the credential is spent at newAccount. Single-use
	// is enforced atomically at the repo (UPDATE ... WHERE consumed_at IS NULL).
	ConsumedAt *time.Time
}

// Usable reports whether the credential may still be consumed at the given time.
func (e EABCredential) Usable(now time.Time) error {
	if e.ConsumedAt != nil {
		return ErrAlreadyConsumed
	}
	if !now.Before(e.ExpiresAt) {
		return ErrExpired
	}
	if !e.Tier.Valid() {
		return ErrTierMismatch
	}
	return nil
}
