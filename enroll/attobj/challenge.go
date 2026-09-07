package attobj

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// ChallengeResponse is the JSON payload of the device-attest-01 challenge
// POST (draft §5 plus the nailed keyBinding extension,
// docs/ATTESTATION.md §1.2). Binary fields are base64url without padding.
type ChallengeResponse struct {
	AttObj     string      `json:"attObj"`
	KeyBinding *KeyBinding `json:"keyBinding,omitempty"`
}

// KeyBinding binds a Secure Enclave signing key to an App Attest
// attestation: the key's SPKI and an assertion over
// KeyBindingClientDataHash(keyAuthorization, spki).
type KeyBinding struct {
	SPKI      string `json:"spki"`
	Assertion string `json:"assertion"`
}

// DecodedChallengeResponse is a ChallengeResponse with the base64url fields
// decoded and the attestation object parsed.
type DecodedChallengeResponse struct {
	Object *Object
	// KeyBindingSPKI and KeyBindingAssertion are nil when no keyBinding
	// was sent.
	KeyBindingSPKI      []byte
	KeyBindingAssertion *AppleAssertion
}

// NewChallengeResponse encodes an attestation object (and optional binding)
// for the challenge POST.
func NewChallengeResponse(attObj, spki, assertion []byte) ChallengeResponse {
	r := ChallengeResponse{AttObj: b64(attObj)}
	if len(spki) > 0 || len(assertion) > 0 {
		r.KeyBinding = &KeyBinding{SPKI: b64(spki), Assertion: b64(assertion)}
	}
	return r
}

// ParseChallengeResponse decodes the challenge POST payload. Unknown JSON
// fields are ignored (draft §5).
func ParseChallengeResponse(payload []byte) (*DecodedChallengeResponse, error) {
	var r ChallengeResponse
	if err := json.Unmarshal(payload, &r); err != nil {
		return nil, fmt.Errorf("%w: payload: %w", ErrMalformed, err)
	}
	raw, err := unb64(r.AttObj)
	if err != nil {
		return nil, fmt.Errorf("%w: attObj: %w", ErrMalformed, err)
	}
	obj, err := Decode(raw)
	if err != nil {
		return nil, err
	}
	out := &DecodedChallengeResponse{Object: obj}
	if r.KeyBinding == nil {
		return out, nil
	}
	if out.KeyBindingSPKI, err = unb64(r.KeyBinding.SPKI); err != nil {
		return nil, fmt.Errorf("%w: keyBinding.spki: %w", ErrMalformed, err)
	}
	assertion, err := unb64(r.KeyBinding.Assertion)
	if err != nil {
		return nil, fmt.Errorf("%w: keyBinding.assertion: %w", ErrMalformed, err)
	}
	if out.KeyBindingAssertion, err = DecodeAppleAssertion(assertion); err != nil {
		return nil, err
	}
	if len(out.KeyBindingSPKI) == 0 {
		return nil, fmt.Errorf("%w: keyBinding without spki", ErrMalformed)
	}
	return out, nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty")
	}
	return base64.RawURLEncoding.DecodeString(s)
}
