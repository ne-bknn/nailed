package domain

import "errors"

// Sentinel errors for invariant violations. Services map these onto transport
// errors (ACME problem documents, HTTP status) at the controller edge.
var (
	// ErrInvalidStateTransition is returned when a state machine is asked to
	// move to a state it cannot legally reach from its current one.
	ErrInvalidStateTransition = errors.New("invalid state transition")
	// ErrExpired marks a time-bounded entity (nonce, EAB, order, authz) used
	// past its expiry.
	ErrExpired = errors.New("entity expired")
	// ErrAlreadyConsumed marks a single-use entity (EAB, nonce) reused.
	ErrAlreadyConsumed = errors.New("entity already consumed")
	// ErrTierMismatch marks an operation whose tier does not match the bound
	// tier of the account/EAB it runs under.
	ErrTierMismatch = errors.New("tier mismatch")
)
