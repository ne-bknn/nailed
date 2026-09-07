package domain

import "time"

// IdentifierType enumerates the ACME identifier types we accept. Both come from
// draft-ietf-acme-device-attest §4.
type IdentifierType string

const (
	// IdentifierHardwareModule is the device-bound identifier
	// (id-on-hardwareModuleName, 1.3.6.1.5.5.7.8.4). Required on every order;
	// its value must match the attested key identity (validation step 3).
	IdentifierHardwareModule IdentifierType = "hardware-module"
	// IdentifierPermanent is the device serial (permanent-identifier). Optional
	// and only where a real serial is attested (not App Attest). Omitted from
	// the cert by default (privacy-preserving issuance, PLAN.md §7).
	IdentifierPermanent IdentifierType = "permanent-identifier"
)

// Identifier is one ACME order identifier.
type Identifier struct {
	Type  IdentifierType
	Value string
}

// OrderState is the ACME order state machine (RFC 8555 §7.1.6).
//
//	pending --> ready --> processing --> valid
//	   |          |           |
//	   +----------+-----------+--> invalid
type OrderState string

// Order states; legal moves are in orderTransitions.
const (
	OrderPending    OrderState = "pending"
	OrderReady      OrderState = "ready"
	OrderProcessing OrderState = "processing"
	OrderValid      OrderState = "valid"
	OrderInvalid    OrderState = "invalid"
)

// Order is an ACME certificate order (PLAN.md §4).
type Order struct {
	ID          string
	AccountID   string
	Identifiers []Identifier
	State       OrderState
	// CSR is the DER-encoded PKCS#10 request submitted at finalize. The key
	// stays in hardware; finalize verifies the CSR public key == attested key.
	CSR []byte
	// Serial is the issued certificate serial, set once the order is valid.
	Serial    string
	ExpiresAt time.Time
	CreatedAt time.Time
}

// orderTransitions encodes the legal next states for each order state.
var orderTransitions = map[OrderState][]OrderState{
	OrderPending:    {OrderReady, OrderInvalid},
	OrderReady:      {OrderProcessing, OrderInvalid},
	OrderProcessing: {OrderValid, OrderInvalid},
	OrderValid:      {},
	OrderInvalid:    {},
}

// TransitionTo moves the order to next, enforcing the RFC 8555 state machine.
func (o *Order) TransitionTo(next OrderState) error {
	for _, allowed := range orderTransitions[o.State] {
		if allowed == next {
			o.State = next
			return nil
		}
	}
	return ErrInvalidStateTransition
}

// HardwareModule returns the required hardware-module identifier, or false if
// the order is malformed (it must carry exactly one).
func (o *Order) HardwareModule() (Identifier, bool) {
	for _, id := range o.Identifiers {
		if id.Type == IdentifierHardwareModule {
			return id, true
		}
	}
	return Identifier{}, false
}
