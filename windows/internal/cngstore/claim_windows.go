//go:build windows

package cngstore

// TPM key attestation through the Platform Crypto Provider — the Phase 4
// spike (README "Attestation"; docs/ATTESTATION.md §1.1 and §3; ra/PLAN.md §3
// "Windows NCryptCreateClaim path"). Nothing here is wired into enrollment:
// the blobs are dumped by `nailed attest-claim` and parsed by
// internal/pcpclaim so the layout can be confirmed on real hardware first.
//
// Constants come from ncrypt.h (Windows SDK) as projected by Microsoft's
// win32metadata; the PCP property names are the NCRYPT_PCP_* strings.

import (
	"errors"
	"fmt"
	"unsafe"
)

// NCryptCreateClaim claim types.
const (
	// NCRYPT_CLAIM_AUTHORITY_ONLY: the AIK's own identity binding.
	ncryptClaimAuthorityOnly = 0x1
	// NCRYPT_CLAIM_SUBJECT_ONLY: TPM2_Certify of hSubjectKey by hAuthorityKey
	// (the AIK) — the operation docs §1.1 is built on.
	ncryptClaimSubjectOnly = 0x2
	// NCRYPT_CLAIM_PLATFORM: TPM2_Quote of the PCRs by hSubjectKey (an AIK)
	// with the TCG log.
	ncryptClaimPlatform = 0x10000
)

// NCryptBuffer types for the claim parameter list.
const (
	ncryptBufferClaimKeyAttestationNonce = 49 // NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE
	ncryptBufferTPMPlatformClaimPCRMask  = 80 // NCRYPTBUFFER_TPM_PLATFORM_CLAIM_PCR_MASK (UINT32)
	ncryptBufferTPMPlatformClaimNonce    = 81 // NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE
	ncryptBufferVersion                  = 0  // NCRYPTBUFFER_VERSION
)

const (
	// NCRYPT_PCP_IDENTITY_KEY: the PCP_KEY_USAGE_POLICY value that makes a
	// key an attestation identity key (a restricted signing key in TPM 2.0
	// terms).
	ncryptPCPIdentityKey = 0x8
	algRSA               = "RSA" // BCRYPT_RSA_ALGORITHM: PCP AIKs are RSA
	aikKeyBits           = 2048

	// DefaultAIKName is the container of the attestation identity key.
	DefaultAIKName = "nailed-aik"
	// DefaultPCRMask selects PCR 0–15 for a platform claim (bit i = PCR i).
	DefaultPCRMask uint32 = 0x0000FFFF
)

// NCrypt property names.
const (
	propPCPKeyUsagePolicy = "PCP_KEY_USAGE_POLICY" // NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY
	propPCPEKCert         = "PCP_EKCERT"           // NCRYPT_PCP_EKCERT_PROPERTY
	propPCPEKNVCert       = "PCP_EKNVCERT"         // NCRYPT_PCP_EKNVCERT_PROPERTY
	propPCPRSAEKNVCert    = "PCP_RSA_EKNVCERT"     // NCRYPT_PCP_RSA_EKNVCERT_PROPERTY
	propPCPECCEKNVCert    = "PCP_ECC_EKNVCERT"     // NCRYPT_PCP_ECC_EKNVCERT_PROPERTY
	propPCPTPM12IDBinding = "PCP_TPM12_IDBINDING"  // NCRYPT_PCP_TPM12_IDBINDING_PROPERTY
	propLength            = "Length"               // NCRYPT_LENGTH_PROPERTY
)

var procCreateClaim = nCrypt.NewProc("NCryptCreateClaim")

// ncryptBuffer mirrors BCryptBuffer (NCryptBuffer): {cbBuffer, BufferType,
// pvBuffer}.
type ncryptBuffer struct {
	size uint32
	typ  uint32
	data unsafe.Pointer
}

// ncryptBufferDesc mirrors BCryptBufferDesc (NCryptBufferDesc): {ulVersion,
// cBuffers, pBuffers}.
type ncryptBufferDesc struct {
	version uint32
	count   uint32
	buffers *ncryptBuffer
}

// GenerateAIK creates an RSA-2048 attestation identity key under name: a
// PCP key with PCP_KEY_USAGE_POLICY = NCRYPT_PCP_IDENTITY_KEY, the only kind
// NCryptCreateClaim accepts as the authority (or as the subject of a
// platform claim). Fails if the container exists unless force is set.
func GenerateAIK(name string, force bool) error {
	prov, err := openProvider()
	if err != nil {
		return err
	}
	defer freeObject(prov)

	flags := uintptr(0)
	if force {
		flags |= ncryptOverwriteKey
	}
	var kh uintptr
	r, _, _ := procCreatePersistedKey.Call(
		prov,
		uintptr(unsafe.Pointer(&kh)),
		uintptr(unsafe.Pointer(wide(algRSA))),
		uintptr(unsafe.Pointer(wide(name))),
		0,
		flags)
	if r != 0 {
		return fmt.Errorf("NCryptCreatePersistedKey(%s): %s", algRSA, nteStatus(r))
	}
	defer freeObject(kh)

	if err := setUint32Property(kh, propPCPKeyUsagePolicy, ncryptPCPIdentityKey); err != nil {
		return err
	}
	if err := setUint32Property(kh, propLength, aikKeyBits); err != nil {
		return err
	}
	r, _, _ = procFinalizeKey.Call(kh, 0)
	if r != 0 {
		return fmt.Errorf("NCryptFinalizeKey(AIK): %s", nteStatus(r))
	}
	return nil
}

// ClaimAuthority runs NCryptCreateClaim(hAIK, NULL, NCRYPT_CLAIM_AUTHORITY_ONLY):
// the AIK's own identity binding as a claim blob, the same material as
// AIKIdentityBinding but in the provider's claim envelope; nonce becomes
// NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE.
func ClaimAuthority(aikName string, nonce []byte) ([]byte, error) {
	prov, err := openProvider()
	if err != nil {
		return nil, err
	}
	defer freeObject(prov)
	ah, err := openKey(prov, aikName)
	if err != nil {
		return nil, err
	}
	defer freeObject(ah)

	var params []ncryptBuffer
	if len(nonce) > 0 {
		params = append(params, bufferOf(ncryptBufferClaimKeyAttestationNonce, nonce))
	}
	return createClaim(ah, 0, ncryptClaimAuthorityOnly, params)
}

// ClaimSubject runs NCryptCreateClaim(hKey, hAIK, NCRYPT_CLAIM_SUBJECT_ONLY):
// the TPM2_Certify of the identity key by the AIK, returned as a raw
// PCP_KEY_ATTESTATION_BLOB (pcpclaim.ParseKeyAttestation); nonce becomes
// NCRYPTBUFFER_CLAIM_KEYATTESTATION_NONCE — qualifyingData in TPM terms, so
// SHA-256(keyAuthorization) goes here for docs §1.1.
func ClaimSubject(keyName, aikName string, nonce []byte) ([]byte, error) {
	prov, err := openProvider()
	if err != nil {
		return nil, err
	}
	defer freeObject(prov)
	kh, err := openKey(prov, keyName)
	if err != nil {
		return nil, err
	}
	defer freeObject(kh)
	ah, err := openKey(prov, aikName)
	if err != nil {
		return nil, err
	}
	defer freeObject(ah)

	var params []ncryptBuffer
	if len(nonce) > 0 {
		params = append(params, bufferOf(ncryptBufferClaimKeyAttestationNonce, nonce))
	}
	return createClaim(kh, ah, ncryptClaimSubjectOnly, params)
}

// ClaimPlatform runs NCryptCreateClaim(hAIK, NULL, NCRYPT_CLAIM_PLATFORM):
// a TPM2_Quote over DefaultPCRMask by the AIK in aikName, returned as a raw
// PCP_PLATFORM_ATTESTATION_BLOB (pcpclaim.ParsePlatformAttestation); nonce
// becomes NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE.
func ClaimPlatform(aikName string, nonce []byte) ([]byte, error) {
	return ClaimPlatformPCRs(aikName, nonce, DefaultPCRMask)
}

// ClaimPlatformPCRs is ClaimPlatform with an explicit PCR selection.
func ClaimPlatformPCRs(aikName string, nonce []byte, pcrMask uint32) ([]byte, error) {
	prov, err := openProvider()
	if err != nil {
		return nil, err
	}
	defer freeObject(prov)
	ah, err := openKey(prov, aikName)
	if err != nil {
		return nil, err
	}
	defer freeObject(ah)

	mask := pcrMask
	params := []ncryptBuffer{{
		size: uint32(unsafe.Sizeof(mask)),
		typ:  ncryptBufferTPMPlatformClaimPCRMask,
		data: unsafe.Pointer(&mask),
	}}
	if len(nonce) > 0 {
		params = append(params, bufferOf(ncryptBufferTPMPlatformClaimNonce, nonce))
	}
	return createClaim(ah, 0, ncryptClaimPlatform, params)
}

// AIKIdentityBinding reads NCRYPT_PCP_TPM12_IDBINDING_PROPERTY of the AIK.
// On TPM 2.0 it is TPM2B_PUBLIC ‖ TPM2B_CREATION_DATA ‖ TPM2B_ATTEST ‖
// TPMT_SIGNATURE (pcpclaim.ParseIdentityBinding); the public area is the
// ak_pub of docs §3 registration.
func AIKIdentityBinding(aikName string) ([]byte, error) {
	prov, err := openProvider()
	if err != nil {
		return nil, err
	}
	defer freeObject(prov)
	ah, err := openKey(prov, aikName)
	if err != nil {
		return nil, err
	}
	defer freeObject(ah)
	return getProperty(ah, propPCPTPM12IDBinding)
}

// EKCertificate returns the TPM's endorsement key certificate as the
// provider reports it (best effort: NCRYPT_PCP_EKCERT_PROPERTY first, then
// the NV-cert variants some firmware exposes instead). The ek_cert of docs
// §3 registration; the exact encoding (a single DER certificate is expected)
// must be confirmed on hardware.
func EKCertificate() ([]byte, error) {
	prov, err := openProvider()
	if err != nil {
		return nil, err
	}
	defer freeObject(prov)

	var errs []error
	for _, name := range []string{propPCPEKCert, propPCPEKNVCert, propPCPRSAEKNVCert, propPCPECCEKNVCert} {
		cert, err := getProperty(prov, name)
		if err == nil && len(cert) > 0 {
			return cert, nil
		}
		if err == nil {
			err = fmt.Errorf("NCryptGetProperty(%s): empty", name)
		}
		errs = append(errs, err)
	}
	return nil, fmt.Errorf("no EK certificate property available: %w", errors.Join(errs...))
}

// createClaim performs the two-call NCryptCreateClaim protocol.
func createClaim(subject, authority uintptr, claimType uint32, params []ncryptBuffer) ([]byte, error) {
	var desc *ncryptBufferDesc
	if len(params) > 0 {
		desc = &ncryptBufferDesc{version: ncryptBufferVersion, count: uint32(len(params)), buffers: &params[0]}
	}
	var size uint32
	r, _, _ := procCreateClaim.Call(
		subject, authority, uintptr(claimType),
		uintptr(unsafe.Pointer(desc)),
		0, 0,
		uintptr(unsafe.Pointer(&size)),
		0)
	if r != 0 {
		return nil, fmt.Errorf("NCryptCreateClaim(%#x, size): %s", claimType, nteStatus(r))
	}
	if size == 0 {
		return nil, fmt.Errorf("NCryptCreateClaim(%#x): empty claim", claimType)
	}
	buf := make([]byte, size)
	r, _, _ = procCreateClaim.Call(
		subject, authority, uintptr(claimType),
		uintptr(unsafe.Pointer(desc)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(size),
		uintptr(unsafe.Pointer(&size)),
		0)
	if r != 0 {
		return nil, fmt.Errorf("NCryptCreateClaim(%#x): %s", claimType, nteStatus(r))
	}
	return buf[:size], nil
}

func bufferOf(typ uint32, data []byte) ncryptBuffer {
	return ncryptBuffer{size: uint32(len(data)), typ: typ, data: unsafe.Pointer(&data[0])}
}

// getProperty performs the two-call NCryptGetProperty protocol on a
// provider or key handle and returns the raw property bytes.
func getProperty(h uintptr, name string) ([]byte, error) {
	var size uint32
	r, _, _ := procGetProperty.Call(
		h,
		uintptr(unsafe.Pointer(wide(name))),
		0, 0,
		uintptr(unsafe.Pointer(&size)),
		0)
	if r != 0 {
		return nil, fmt.Errorf("NCryptGetProperty(%s, size): %s", name, nteStatus(r))
	}
	if size == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, size)
	r, _, _ = procGetProperty.Call(
		h,
		uintptr(unsafe.Pointer(wide(name))),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(size),
		uintptr(unsafe.Pointer(&size)),
		0)
	if r != 0 {
		return nil, fmt.Errorf("NCryptGetProperty(%s): %s", name, nteStatus(r))
	}
	return buf[:size], nil
}

// setUint32Property sets a DWORD property on a key before it is finalized.
func setUint32Property(kh uintptr, name string, value uint32) error {
	v := value
	r, _, _ := procSetProperty.Call(
		kh,
		uintptr(unsafe.Pointer(wide(name))),
		uintptr(unsafe.Pointer(&v)),
		unsafe.Sizeof(v),
		0)
	if r != 0 {
		return fmt.Errorf("NCryptSetProperty(%s): %s", name, nteStatus(r))
	}
	return nil
}
