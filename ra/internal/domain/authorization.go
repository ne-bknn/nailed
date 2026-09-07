package domain

import "time"

// AuthzStatus is the ACME authorization status (RFC 8555 §7.1.6).
type AuthzStatus string

// Authorization statuses. An authorization is valid once its single challenge
// is; invalid or expired ones never recover.
const (
	AuthzPending AuthzStatus = "pending"
	AuthzValid   AuthzStatus = "valid"
	AuthzInvalid AuthzStatus = "invalid"
	AuthzExpired AuthzStatus = "expired"
)

// Authorization is an ACME authorization over one order identifier (PLAN.md §4).
// For this system it always carries a single device-attest-01 challenge.
type Authorization struct {
	ID         string
	OrderID    string
	Identifier Identifier
	Status     AuthzStatus
	ExpiresAt  time.Time
	// AttestedPub is the attested public key (SubjectPublicKeyInfo DER)
	// recorded when the challenge validated; finalize requires the CSR key
	// to equal it byte for byte (docs/ATTESTATION.md §4).
	AttestedPub []byte
	// DeviceID is the registry device the attestation resolved to, if any.
	DeviceID string
}

// ChallengeType enumerates supported challenges. Only one is used here.
type ChallengeType string

// ChallengeDeviceAttest01 is draft-ietf-acme-device-attest's challenge: the
// response carries a WebAuthn attestation object in attObj.
const ChallengeDeviceAttest01 ChallengeType = "device-attest-01"

// ChallengeStatus is the ACME challenge status (RFC 8555 §8).
type ChallengeStatus string

// Challenge statuses; legal moves are in challengeTransitions.
const (
	ChallengePending    ChallengeStatus = "pending"
	ChallengeProcessing ChallengeStatus = "processing"
	ChallengeValid      ChallengeStatus = "valid"
	ChallengeInvalid    ChallengeStatus = "invalid"
)

// Challenge is a device-attest-01 challenge (PLAN.md §2, §8). The key
// authorization (token ‖ account-key thumbprint) doubles as the attestation
// nonce (attToBeSigned), binding the attestation to this account and providing
// anti-replay freshness in one move.
type Challenge struct {
	ID      string
	AuthzID string
	Type    ChallengeType
	// Token is the per-challenge random value (≥128 bits entropy, base64url, no
	// padding — draft §8).
	Token string
	// KeyAuthorization is the full token ‖ thumbprint value the client must feed
	// to the attestation (TPM2_Certify qualifyingData / App Attest
	// clientDataHash). Stored so validation can compare against the attestation.
	KeyAuthorization string
	Status           ChallengeStatus
	ValidatedAt      *time.Time
}

// challengeTransitions encodes the legal next states for each challenge state.
var challengeTransitions = map[ChallengeStatus][]ChallengeStatus{
	ChallengePending:    {ChallengeProcessing, ChallengeValid, ChallengeInvalid},
	ChallengeProcessing: {ChallengeValid, ChallengeInvalid},
	ChallengeValid:      {},
	ChallengeInvalid:    {},
}

// TransitionTo moves the challenge to next, enforcing the RFC 8555 state machine.
func (c *Challenge) TransitionTo(next ChallengeStatus) error {
	for _, allowed := range challengeTransitions[c.Status] {
		if allowed == next {
			c.Status = next
			return nil
		}
	}
	return ErrInvalidStateTransition
}
