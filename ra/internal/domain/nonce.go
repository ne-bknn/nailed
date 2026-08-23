package domain

import "time"

// Nonce is the anti-replay value for ACME JWS (RFC 8555 §6.5). Issued by
// newNonce (or piggy-backed on any response), short-TTL, and single-use: a
// nonce is consumed by the request that carries it. Stored in Postgres, not a
// separate cache (PLAN.md §2).
type Nonce struct {
	Value     string
	ExpiresAt time.Time
}

// Usable reports whether the nonce is still valid at the given time. Single-use
// is enforced by deletion at the repo on consumption.
func (n Nonce) Usable(now time.Time) error {
	if !now.Before(n.ExpiresAt) {
		return ErrExpired
	}
	return nil
}
