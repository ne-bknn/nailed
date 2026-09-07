package domain

import (
	"crypto"
	"time"
)

// AccountStatus is the ACME account status (RFC 8555 §7.1.2).
type AccountStatus string

// Account statuses. Only AccountValid may act; deactivation is client-initiated
// (RFC 8555 §7.3.6), revocation is the server's.
const (
	AccountValid       AccountStatus = "valid"
	AccountDeactivated AccountStatus = "deactivated"
	AccountRevoked     AccountStatus = "revoked"
)

// Account is a durable ACME account (PLAN.md §4). The account key authenticates
// every subsequent request — including renewals — so no SSO is needed after the
// EAB is consumed. The account inherits the EAB's bound identity and tier.
type Account struct {
	ID string
	// PublicKey is the account key. The JWS signature on every ACME request is
	// verified against it; its thumbprint forms half of the key authorization.
	PublicKey crypto.PublicKey
	// Thumbprint is the RFC 7638 JWK thumbprint of PublicKey, cached for key
	// authorization construction (token ‖ thumbprint, RFC 8555 §8.1).
	Thumbprint string

	// Subject and Tier are inherited from the consumed EAB at newAccount.
	Subject string
	Tier    Tier

	Status    AccountStatus
	CreatedAt time.Time
}

// Active reports whether the account may perform operations.
func (a Account) Active() bool {
	return a.Status == AccountValid
}
