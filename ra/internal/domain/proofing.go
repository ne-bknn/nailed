package domain

import "time"

// ProofingOutcome is the result an officer records for an in-person verification.
type ProofingOutcome string

// Proofing outcomes. Only ProofingApproved advances the device to
// ProofingVerified; a rejection is recorded but changes nothing.
const (
	ProofingApproved ProofingOutcome = "approved"
	ProofingRejected ProofingOutcome = "rejected"
)

// ProofingEvent records an in-person verification at tech support (PLAN.md §4,
// §8 tier 2). An approved event marks the bound Device verified.
type ProofingEvent struct {
	ID       string
	DeviceID string
	Subject  string
	// Officer is the RA officer who performed the verification.
	Officer string
	// Evidence is a free-form note on what was checked (kept minimal per §7).
	Evidence  string
	Outcome   ProofingOutcome
	CreatedAt time.Time
}
