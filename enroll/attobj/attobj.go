// Package attobj is the shared wire codec for device-attest-01
// (draft-ietf-acme-device-attest-07 §5): the WebAuthn attestation object
// envelope, the two statement formats nailed accepts ("tpm" and
// "apple-appattest"), the App Attest assertion used for key binding, the
// hardware-module identifier grammar (§4), and the ACME challenge-response
// payload. Clients encode, the RA decodes; docs/ATTESTATION.md is the prose
// contract this package implements. No verification happens here.
package attobj

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/fxamacker/cbor/v2"
)

// Attestation statement format identifiers (IANA WebAuthn registry).
const (
	FormatTPM            = "tpm"
	FormatAppleAppAttest = "apple-appattest"
)

// COSE algorithm identifiers used in the tpm statement's alg field.
const (
	AlgES256 int64 = -7
	AlgRS256 int64 = -257
)

// TPMVersion is the only value WebAuthn §8.3 allows in the tpm statement's
// ver field.
const TPMVersion = "2.0"

// Object is the WebAuthn attestation object (§6.5.4) as carried in attObj.
// AttStmt stays raw so the format-specific statement can be decoded after
// dispatching on Format.
type Object struct {
	Format   string          `cbor:"fmt"`
	AttStmt  cbor.RawMessage `cbor:"attStmt"`
	AuthData []byte          `cbor:"authData,omitempty"`
}

// TPMStatement is the WebAuthn "tpm" attestation statement (§8.3). See
// docs/ATTESTATION.md §1.1 for the exact byte encodings of each field.
type TPMStatement struct {
	Version string `cbor:"ver"`
	Alg     int64  `cbor:"alg"`
	// X5c is the AK certificate chain, leaf first. Optional (nailed
	// relaxation): absent means the AK is registered with the RA.
	X5c      [][]byte `cbor:"x5c,omitempty"`
	Sig      []byte   `cbor:"sig"`
	CertInfo []byte   `cbor:"certInfo"`
	PubArea  []byte   `cbor:"pubArea"`
}

// AppleAppAttestStatement is the "apple-appattest" statement emitted by
// DCAppAttestService: the credential certificate chain and Apple's receipt.
type AppleAppAttestStatement struct {
	X5c     [][]byte `cbor:"x5c"`
	Receipt []byte   `cbor:"receipt"`
}

// AppleAssertion is the App Attest assertion object returned by
// generateAssertion; nailed uses it to bind the Secure Enclave signing key to
// the attested App Attest key (docs/ATTESTATION.md §1.2).
type AppleAssertion struct {
	Signature         []byte `cbor:"signature"`
	AuthenticatorData []byte `cbor:"authenticatorData"`
}

// ErrMalformed wraps every decoding failure so callers can map it to the ACME
// badAttestationStatement problem without inspecting the cause.
var ErrMalformed = errors.New("attobj: malformed")

// maxNestedLevels bounds CBOR nesting; the structures here are two deep.
const maxNestedLevels = 8

//nolint:gochecknoglobals // immutable codec modes built once
var (
	encMode = mustEncMode()
	decMode = mustDecMode()
)

func mustEncMode() cbor.EncMode {
	// CTAP2 canonical form is what WebAuthn verifiers expect.
	em, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(err) //nolint:forbidigo // static options cannot fail; a failure is a programmer error
	}
	return em
}

func mustDecMode() cbor.DecMode {
	// Strict on purpose: exact (case-sensitive) keys, no unknown keys, no
	// tags, no indefinite lengths — the RA decodes untrusted input and
	// everything it accepts must re-encode canonically.
	dm, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		MaxNestedLevels:   maxNestedLevels,
	}.DecMode()
	if err != nil {
		panic(err) //nolint:forbidigo // static options cannot fail; a failure is a programmer error
	}
	return dm
}

// Encode serializes an attestation object in CTAP2 canonical CBOR.
func Encode(o *Object) ([]byte, error) {
	if o.Format == "" {
		return nil, fmt.Errorf("%w: empty fmt", ErrMalformed)
	}
	if len(o.AttStmt) == 0 {
		return nil, fmt.Errorf("%w: empty attStmt", ErrMalformed)
	}
	out, err := encMode.Marshal(o)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return out, nil
}

// Decode parses an attestation object. It accepts any statement format; use
// the typed accessors to decode the statement.
func Decode(raw []byte) (*Object, error) {
	var o Object
	if err := decMode.Unmarshal(raw, &o); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if o.Format == "" {
		return nil, fmt.Errorf("%w: empty fmt", ErrMalformed)
	}
	if len(o.AttStmt) == 0 {
		return nil, fmt.Errorf("%w: empty attStmt", ErrMalformed)
	}
	return &o, nil
}

// EncodeTPM builds a tpm-format object. AuthData is omitted per draft §5.
func EncodeTPM(st *TPMStatement) ([]byte, error) {
	if st.Version != TPMVersion {
		return nil, fmt.Errorf("%w: tpm ver must be %q", ErrMalformed, TPMVersion)
	}
	stmt, err := encMode.Marshal(st)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return Encode(&Object{Format: FormatTPM, AttStmt: stmt})
}

// TPM decodes the statement of a tpm-format object.
func (o *Object) TPM() (*TPMStatement, error) {
	if o.Format != FormatTPM {
		return nil, fmt.Errorf("%w: fmt is %q, want %q", ErrMalformed, o.Format, FormatTPM)
	}
	var st TPMStatement
	if err := decMode.Unmarshal(o.AttStmt, &st); err != nil {
		return nil, fmt.Errorf("%w: tpm attStmt: %w", ErrMalformed, err)
	}
	if st.Version != TPMVersion {
		return nil, fmt.Errorf("%w: tpm ver %q", ErrMalformed, st.Version)
	}
	if len(st.Sig) == 0 || len(st.CertInfo) == 0 || len(st.PubArea) == 0 {
		return nil, fmt.Errorf("%w: tpm attStmt missing sig, certInfo or pubArea", ErrMalformed)
	}
	return &st, nil
}

// EncodeAppleAppAttest builds an apple-appattest object. Real objects come
// from DeviceCheck verbatim; this exists for tests and symmetry.
func EncodeAppleAppAttest(st *AppleAppAttestStatement, authData []byte) ([]byte, error) {
	stmt, err := encMode.Marshal(st)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return Encode(&Object{Format: FormatAppleAppAttest, AttStmt: stmt, AuthData: authData})
}

// AppleAppAttest decodes the statement of an apple-appattest object.
func (o *Object) AppleAppAttest() (*AppleAppAttestStatement, error) {
	if o.Format != FormatAppleAppAttest {
		return nil, fmt.Errorf("%w: fmt is %q, want %q", ErrMalformed, o.Format, FormatAppleAppAttest)
	}
	var st AppleAppAttestStatement
	if err := decMode.Unmarshal(o.AttStmt, &st); err != nil {
		return nil, fmt.Errorf("%w: apple-appattest attStmt: %w", ErrMalformed, err)
	}
	if len(st.X5c) == 0 {
		return nil, fmt.Errorf("%w: apple-appattest attStmt without x5c", ErrMalformed)
	}
	if len(o.AuthData) == 0 {
		return nil, fmt.Errorf("%w: apple-appattest object without authData", ErrMalformed)
	}
	return &st, nil
}

// EncodeAppleAssertion serializes an App Attest assertion object.
func EncodeAppleAssertion(a *AppleAssertion) ([]byte, error) {
	out, err := encMode.Marshal(a)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return out, nil
}

// DecodeAppleAssertion parses an App Attest assertion object.
func DecodeAppleAssertion(raw []byte) (*AppleAssertion, error) {
	var a AppleAssertion
	if err := decMode.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("%w: assertion: %w", ErrMalformed, err)
	}
	if len(a.Signature) == 0 || len(a.AuthenticatorData) == 0 {
		return nil, fmt.Errorf("%w: assertion missing signature or authenticatorData", ErrMalformed)
	}
	return &a, nil
}

// KeyAuthorizationHash is the SHA-256 of the key authorization string: the
// TPM qualifyingData and the App Attest clientDataHash
// (docs/ATTESTATION.md §1).
func KeyAuthorizationHash(keyAuthorization string) []byte {
	sum := sha256.Sum256([]byte(keyAuthorization))
	return sum[:]
}

// AppleNonce is Apple's attestation nonce: SHA-256(authData ‖ clientDataHash).
func AppleNonce(authData, clientDataHash []byte) []byte {
	return sha256Sum(slices.Concat(authData, clientDataHash))
}

// KeyBindingClientDataHash is the clientDataHash of the App Attest assertion
// that binds the Secure Enclave key: SHA-256(keyAuthorization ‖ spki).
func KeyBindingClientDataHash(keyAuthorization string, spki []byte) []byte {
	return sha256Sum(slices.Concat([]byte(keyAuthorization), spki))
}
