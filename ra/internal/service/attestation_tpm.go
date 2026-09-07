package service

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/attest"
	"github.com/ne-bknn/nailed/ra/internal/domain"
)

// validateTPM verifies a WebAuthn "tpm" statement (WebAuthn §8.3
// verification procedure, docs/ATTESTATION.md §1.1):
//
//  1. pubArea is a canonical TPMT_PUBLIC whose attributes make the key a
//     non-restricted signing key that cannot leave this TPM;
//  2. certInfo is a canonical TPMS_ATTEST from TPM2_Certify with
//     extraData == SHA-256(keyAuthorization) — the anti-replay and account
//     binding — and attested.name == Name(pubArea);
//  3. the AK is resolved from x5c (chained to the AK roots) or from the
//     device registered under the order's serial, and the identifier must
//     match it (§2);
//  4. sig verifies over certInfo under the AK.
//
// The attested key (pubArea) becomes the SPKI the CSR must carry.
func (s *Attestation) validateTPM(
	ctx context.Context, acc domain.Account, ch domain.Challenge, hw attobj.HardwareModule,
	resp *attobj.DecodedChallengeResponse,
) (domain.AttestationResult, error) {
	st, err := resp.Object.TPM()
	if err != nil {
		return domain.AttestationResult{}, badAttestation("%v", err)
	}
	if hw.HWType != attobj.OIDTPM {
		return domain.AttestationResult{}, badAttestation("identifier hwType %q is not the TPM type", hw.HWType)
	}
	if resp.KeyBindingSPKI != nil {
		return domain.AttestationResult{}, badAttestation("keyBinding is not valid for the tpm format")
	}

	leafPub, err := attest.ParsePublic(st.PubArea)
	if err != nil {
		return domain.AttestationResult{}, badAttestation("%v", err)
	}
	if err = attest.CheckLeafAttributes(leafPub.ObjectAttributes); err != nil {
		return domain.AttestationResult{}, badAttestation("%v", err)
	}
	spki, err := attest.SPKI(leafPub)
	if err != nil {
		return domain.AttestationResult{}, badAttestation("%v", err)
	}

	certify, err := attest.ParseCertify(st.CertInfo)
	if err != nil {
		return domain.AttestationResult{}, badAttestation("%v", err)
	}
	if !bytes.Equal(certify.ExtraData, attobj.KeyAuthorizationHash(ch.KeyAuthorization)) {
		return domain.AttestationResult{}, badAttestation("certInfo.extraData does not match the key authorization")
	}
	name, err := attest.Name(st.PubArea, leafPub.NameAlg)
	if err != nil {
		return domain.AttestationResult{}, badAttestation("%v", err)
	}
	if !bytes.Equal(certify.AttestedName, name) {
		return domain.AttestationResult{}, badAttestation("certInfo.attested.name does not match pubArea")
	}

	akKey, deviceID, err := s.resolveAK(ctx, acc, hw, st)
	if err != nil {
		return domain.AttestationResult{}, err
	}
	if err = attest.VerifyCertifySignature(st.Alg, akKey, st.CertInfo, st.Sig); err != nil {
		return domain.AttestationResult{}, badAttestation("%v", err)
	}
	return trusted(domain.AttestTPM, spki, hw.Serial, deviceID), nil
}

// resolveAK returns the AK public key that must have signed certInfo and
// the device it belongs to (docs/ATTESTATION.md §1.1, §2).
//
// With x5c the chain is the authority: it must verify to the AK roots, and
// when a device is registered under the serial its AK must be the chain's
// key. Without a registered device the serial cannot be the contract's
// SHA-256(TPMT_PUBLIC) — an AK certificate carries only an SPKI — so it must
// be the lowercase hex SHA-256 of x5c[0]'s SubjectPublicKeyInfo DER, and no
// device row is linked.
//
// Without x5c the registry is the authority: the device registered under
// the serial by privacy-CA registration (§3) supplies the AK. Either way a
// registered device must be owned by the account's subject.
func (s *Attestation) resolveAK(
	ctx context.Context, acc domain.Account, hw attobj.HardwareModule, st *attobj.TPMStatement,
) (crypto.PublicKey, string, error) {
	dev, found, err := s.deviceBySerial(ctx, hw.Serial)
	if err != nil {
		return nil, "", err
	}
	if found {
		if dev.AttestationFormat != domain.AttestTPM {
			return nil, "", badAttestation("identifier belongs to a %s device", dev.AttestationFormat)
		}
		if dev.OwnerSubject != acc.Subject {
			return nil, "", badAttestation("device is registered to another subject")
		}
	}
	if len(st.X5c) > 0 {
		return s.akFromChain(hw, st.X5c, dev, found)
	}
	if !found {
		return nil, "", badAttestation("no device registered for identifier and no x5c")
	}
	key, err := registeredAK(dev)
	if err != nil {
		return nil, "", err
	}
	if attobj.TPMSerial(dev.AKPub) != hw.Serial {
		return nil, "", badAttestation("registered ak does not match identifier")
	}
	return key, dev.ID, nil
}

// akFromChain is the x5c branch of resolveAK.
func (s *Attestation) akFromChain(
	hw attobj.HardwareModule, x5c [][]byte, dev domain.Device, found bool,
) (crypto.PublicKey, string, error) {
	akCert, err := attest.VerifyAKChain(x5c, s.Trust.AKRoots(), s.Now())
	if err != nil {
		return nil, "", badAttestation("%v", err)
	}
	if !found {
		sum := sha256.Sum256(akCert.RawSubjectPublicKeyInfo)
		if hex.EncodeToString(sum[:]) != hw.Serial {
			return nil, "", badAttestation("identifier does not match the x5c ak key")
		}
		return akCert.PublicKey, "", nil
	}
	registered, err := registeredAK(dev)
	if err != nil {
		return nil, "", err
	}
	if !keysEqual(registered, akCert.PublicKey) {
		return nil, "", badAttestation("x5c ak key differs from the registered ak")
	}
	return akCert.PublicKey, dev.ID, nil
}

// registeredAK parses and re-checks the stored AK.
func registeredAK(dev domain.Device) (crypto.PublicKey, error) {
	akPub, err := attest.ParsePublic(dev.AKPub)
	if err != nil {
		return nil, badAttestation("registered ak: %v", err)
	}
	if err = attest.CheckAKAttributes(akPub.ObjectAttributes); err != nil {
		return nil, badAttestation("registered %v", err)
	}
	key, err := attest.PublicKey(akPub)
	if err != nil {
		return nil, badAttestation("registered ak: %v", err)
	}
	return key, nil
}

// keysEqual compares public keys through the Equal method every standard
// key type implements.
func keysEqual(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}
