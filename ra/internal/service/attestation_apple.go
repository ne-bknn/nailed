package service

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"

	"github.com/ne-bknn/nailed/enroll/attobj"
	"github.com/ne-bknn/nailed/ra/internal/attest"
	"github.com/ne-bknn/nailed/ra/internal/domain"
	"github.com/ne-bknn/nailed/ra/internal/rnd"
)

// validateApple verifies an "apple-appattest" statement (Apple, "Validating
// apps that connect to your server", steps 1–9; docs/ATTESTATION.md §1.2) and
// the nailed key binding that ties the Secure Enclave signing key to the
// attested App Attest key. The App Attest key attests the app; the SPKI in
// keyBinding is what the certificate is issued to. The device is upserted
// under the App Attest key identifier, owned by the account's subject.
func (s *Attestation) validateApple(
	ctx context.Context, acc domain.Account, ch domain.Challenge, hw attobj.HardwareModule,
	resp *attobj.DecodedChallengeResponse,
) (domain.AttestationResult, error) {
	st, err := resp.Object.AppleAppAttest()
	if err != nil {
		return domain.AttestationResult{}, badAttestation("%v", err)
	}
	if hw.HWType != attobj.OIDAppAttest {
		return domain.AttestationResult{},
			badAttestation("identifier hwType %q is not the App Attest type", hw.HWType)
	}
	if s.AppleAppID == "" {
		return domain.AttestationResult{}, badAttestation("apple app id is not configured")
	}
	rpIDHash := sha256.Sum256([]byte(s.AppleAppID))

	credCert, appKey, err := attest.VerifyAppleChain(st.X5c, s.Trust.AppleRoot(), s.Now())
	if err != nil {
		return domain.AttestationResult{}, badAttestation("%v", err)
	}
	keyID, err := s.checkAppleAttestation(resp.Object.AuthData, credCert, appKey, ch, rpIDHash[:])
	if err != nil {
		return domain.AttestationResult{}, err
	}
	if hw.Serial != attobj.AppleSerial(keyID) {
		return domain.AttestationResult{}, badAttestation("identifier does not match the App Attest key")
	}

	spki, err := checkKeyBinding(resp, appKey, ch, rpIDHash[:])
	if err != nil {
		return domain.AttestationResult{}, err
	}

	id, err := rnd.Token()
	if err != nil {
		return domain.AttestationResult{}, err
	}
	dev, err := s.Devices.Upsert(ctx, domain.Device{
		ID:                id,
		OwnerSubject:      acc.Subject,
		Platform:          domain.PlatformMacOS,
		AttestationFormat: domain.AttestAppleAppAttest,
		Serial:            hw.Serial,
		AttestedPub:       credCert.RawSubjectPublicKeyInfo,
		AppAttestKeyID:    hex.EncodeToString(keyID),
		ProofingState:     domain.ProofingNone,
	})
	if err != nil {
		return domain.AttestationResult{}, err
	}
	return trusted(domain.AttestAppleAppAttest, spki, hw.Serial, dev.ID), nil
}

// checkAppleAttestation runs Apple steps 2–9 over authData and credCert and
// returns the App Attest key identifier.
func (s *Attestation) checkAppleAttestation(
	rawAuthData []byte, credCert *x509.Certificate, appKey *ecdsa.PublicKey, ch domain.Challenge, rpIDHash []byte,
) ([]byte, error) {
	authData, err := attobj.ParseAuthData(rawAuthData)
	if err != nil {
		return nil, badAttestation("%v", err)
	}
	// Steps 2–4: the nonce in credCert covers authData and our clientDataHash.
	nonce, err := attest.AppleNonceExtension(credCert)
	if err != nil {
		return nil, badAttestation("%v", err)
	}
	want := attobj.AppleNonce(rawAuthData, attobj.KeyAuthorizationHash(ch.KeyAuthorization))
	if !bytes.Equal(nonce, want) {
		return nil, badAttestation("credCert nonce does not match authData and the key authorization")
	}
	// Step 5: the key identifier is the hash of credCert's key.
	keyID, err := attobj.AppleKeyID(appKey)
	if err != nil {
		return nil, badAttestation("%v", err)
	}
	if authData.Flags&attobj.FlagAttestedCredentialData == 0 {
		return nil, badAttestation("authData carries no attested credential data")
	}
	// Step 6: rpIdHash is the App ID.
	if !bytes.Equal(authData.RPIDHash, rpIDHash) {
		return nil, badAttestation("authData.rpIdHash does not match the configured App ID")
	}
	// Step 7: a fresh key has never signed.
	if authData.SignCount != 0 {
		return nil, badAttestation("authData.signCount is %d, want 0", authData.SignCount)
	}
	// Step 8: environment.
	if err = attest.CheckAAGUID(authData.AAGUID, s.AppleDevelopment); err != nil {
		return nil, badAttestation("%v", err)
	}
	// Step 9: credentialId is the key identifier; the embedded COSE key is
	// the same key.
	if !bytes.Equal(authData.CredentialID, keyID) {
		return nil, badAttestation("authData.credentialId does not match the credCert key")
	}
	cosePub, err := attobj.ParseCOSEP256(authData.CredentialPublicKey)
	if err != nil {
		return nil, badAttestation("%v", err)
	}
	if !cosePub.Equal(appKey) {
		return nil, badAttestation("authData credential public key differs from the credCert key")
	}
	return keyID, nil
}

// checkKeyBinding verifies the assertion over SHA-256(keyAuthorization ‖
// spki) under the App Attest key (Apple, "Verify the assertion") and returns
// the Secure Enclave key's SPKI, which must be ECDSA P-256.
func checkKeyBinding(
	resp *attobj.DecodedChallengeResponse, appKey *ecdsa.PublicKey, ch domain.Challenge, rpIDHash []byte,
) ([]byte, error) {
	if resp.KeyBindingSPKI == nil || resp.KeyBindingAssertion == nil {
		return nil, badAttestation("apple-appattest requires keyBinding")
	}
	spki := resp.KeyBindingSPKI
	seKey, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, badAttestation("keyBinding.spki: %v", err)
	}
	if ec, ok := seKey.(*ecdsa.PublicKey); !ok || ec.Curve != elliptic.P256() {
		return nil, badAttestation("keyBinding.spki is not an ECDSA P-256 key")
	}
	assertion := resp.KeyBindingAssertion
	authData, err := attobj.ParseAuthData(assertion.AuthenticatorData)
	if err != nil {
		return nil, badAttestation("assertion: %v", err)
	}
	if !bytes.Equal(authData.RPIDHash, rpIDHash) {
		return nil, badAttestation("assertion rpIdHash does not match the configured App ID")
	}
	if authData.SignCount == 0 {
		return nil, badAttestation("assertion signCount is 0")
	}
	nonce := attobj.AppleNonce(assertion.AuthenticatorData, attobj.KeyBindingClientDataHash(ch.KeyAuthorization, spki))
	if err := attest.VerifyAppleSignature(appKey, nonce, assertion.Signature); err != nil {
		return nil, badAttestation("keyBinding: %v", err)
	}
	return spki, nil
}
