package attest

import (
	"crypto"
	"fmt"

	legacytpm2 "github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/legacy/tpm2/credactivation"
	"github.com/google/go-tpm/tpm2"
)

// ekSymBlockSize is the AES key size, in bytes, of the TCG default EK
// templates (AES-128 CFB); credential protection derives its symmetric key
// at this size (TCG EK Credential Profile §2.1.5.1).
const ekSymBlockSize = 16

// MakeCredential wraps secret to the EK for the AK named by akPub, as
// TPM2_MakeCredential would (TPM 2.0 Part 1 §24). The returned blobs are the
// TPM2B_ID_OBJECT and TPM2B_ENCRYPTED_SECRET exactly as
// credactivation.Generate produces them — size prefixes included — which is
// the wire form of docs/ATTESTATION.md §3.
func MakeCredential(akPub *tpm2.TPMTPublic, ekPub crypto.PublicKey, secret []byte) ([]byte, []byte, error) {
	name, err := tpm2.ObjectName(akPub)
	if err != nil {
		return nil, nil, fmt.Errorf("ak name: %w", err)
	}
	if _, err = akPub.NameAlg.Hash(); err != nil {
		return nil, nil, fmt.Errorf("ak name: %w", err)
	}
	// The Name is nameAlg ‖ digest; the legacy HashValue splits the two.
	aik := &legacytpm2.HashValue{
		Alg:   legacytpm2.Algorithm(akPub.NameAlg),
		Value: name.Buffer[2:],
	}
	credBlob, encSecret, err := credactivation.Generate(aik, ekPub, ekSymBlockSize, secret)
	if err != nil {
		return nil, nil, fmt.Errorf("make credential: %w", err)
	}
	return credBlob, encSecret, nil
}
