package tpmkey

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Attestation primitives for device-attest-01 (docs/ATTESTATION.md §1.1, §3):
// the attestation key (AK), the endorsement key certificate, credential
// activation against the RA's privacy-CA challenge, and TPM2_Certify of the
// leaf under the AK. Like the rest of the package every call opens a fresh
// connection and flushes everything it loaded before returning.
//
// Transient object budget: a physical TPM guarantees only three loaded
// objects, so the SRK is flushed as soon as the children are loaded and the
// EK is created only after that.

// EKKind names the TCG default EK template an EK certificate belongs to
// (TCG EK Credential Profile, low range).
type EKKind int

const (
	// EKRSA is the RSA-2048 EK (template B.3, certificate at NV 0x01C00002).
	EKRSA EKKind = iota + 1
	// EKECC is the ECC NIST P-256 EK (template B.4, certificate at NV 0x01C0000A).
	EKECC
)

// String names the EK kind for logs and the device record.
func (k EKKind) String() string {
	switch k {
	case EKRSA:
		return "rsa2048"
	case EKECC:
		return "ecc-p256"
	default:
		return fmt.Sprintf("ekkind(%d)", int(k))
	}
}

// EK certificate NV indices (TCG EK Credential Profile §2.2.1.4).
const (
	nvEKCertRSA = tpm2.TPMHandle(0x01C00002)
	nvEKCertECC = tpm2.TPMHandle(0x01C0000A)
)

// defaultNVBufferMax is the NV read chunk when the TPM does not report
// TPM2_PT_NV_BUFFER_MAX.
const defaultNVBufferMax = 512

// maxQualifyingData is the TPM2B_DATA capacity (sizeof TPMT_HA).
const maxQualifyingData = 64

// tpm2bSizeLen is the size prefix of every TPM2B structure.
const tpm2bSizeLen = 2

// CertifyResult is the raw material of the WebAuthn tpm statement
// (docs/ATTESTATION.md §1.1): all three without TPM2B size prefixes.
type CertifyResult struct {
	// CertInfo is the TPMS_ATTEST the TPM signed.
	CertInfo []byte
	// Sig is the ECDSA signature over CertInfo as ASN.1 DER ECDSA-Sig-Value.
	Sig []byte
	// PubArea is the attested leaf's TPMT_PUBLIC.
	PubArea []byte
}

// akTemplate is the AK: a restricted ECDSA/SHA-256 P-256 signing key that
// can only sign TPM-generated structures such as TPMS_ATTEST.
func akTemplate() tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			Restricted:          true,
			SignEncrypt:         true,
		},
		Parameters: tpm2.NewTPMUPublicParms(
			tpm2.TPMAlgECC,
			&tpm2.TPMSECCParms{
				Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
				Scheme: tpm2.TPMTECCScheme{
					Scheme: tpm2.TPMAlgECDSA,
					Details: tpm2.NewTPMUAsymScheme(
						tpm2.TPMAlgECDSA,
						&tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256},
					),
				},
				CurveID: tpm2.TPMECCNistP256,
				KDF:     tpm2.TPMTKDFScheme{Scheme: tpm2.TPMAlgNull},
			},
		),
	}
}

func ecdsaSHA256Scheme() tpm2.TPMTSigScheme {
	return tpm2.TPMTSigScheme{
		Scheme:  tpm2.TPMAlgECDSA,
		Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: tpm2.TPMAlgSHA256}),
	}
}

// CreateAK creates the attestation key under the same deterministically
// re-derived SRK the leaf uses and returns it as a TSS2 PEM blob. The key
// has no authValue: possession of the blob plus this TPM is the credential,
// and the RA binds it to the EK via credential activation.
//
// Because go-tpm-keyfiles' NewLoadableKey cannot express restricted keys,
// the object is created with tpm2.Create directly and wrapped with
// keyfile.NewTPMKey (loadable-key OID, owner-hierarchy parent), which is
// exactly what NewLoadableKey would have produced.
func CreateAK(open Opener) ([]byte, error) {
	t, err := open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = t.Close() }()

	sess := keyfile.NewTPMSession(t)
	srk, err := keyfile.GetParentHandle(sess, tpm2.TPMRHOwner, nil /* ownerAuth */)
	if err != nil {
		return nil, fmt.Errorf("create srk: %w", err)
	}
	defer sess.FlushHandle()

	rsp, err := tpm2.Create{
		ParentHandle: *srk,
		InPublic:     tpm2.New2B(akTemplate()),
	}.Execute(t, sess.GetHMAC())
	if err != nil {
		return nil, fmt.Errorf("create ak: %w", err)
	}
	key := keyfile.NewTPMKey(keyfile.OIDLoadableKey, rsp.OutPublic, rsp.OutPrivate,
		keyfile.WithDescription("nailed attestation key"))

	var buf bytes.Buffer
	if err := keyfile.Encode(&buf, key); err != nil {
		return nil, fmt.Errorf("encode ak: %w", err)
	}
	return buf.Bytes(), nil
}

// AKPublicArea returns the AK's marshaled TPMT_PUBLIC (no size prefix):
// the input of attobj.TPMIdentifier and the registration's ak_pub.
func AKPublicArea(akPEM []byte) ([]byte, error) {
	key, err := keyfile.Decode(akPEM)
	if err != nil {
		return nil, fmt.Errorf("decode ak: %w", err)
	}
	pub := key.Pubkey.Bytes()
	if len(pub) == 0 {
		return nil, errors.New("ak blob has no public area")
	}
	return bytes.Clone(pub), nil
}

// AKPublicKey returns the AK's public key from its blob (no TPM access).
func AKPublicKey(akPEM []byte) (crypto.PublicKey, error) {
	key, err := keyfile.Decode(akPEM)
	if err != nil {
		return nil, fmt.Errorf("decode ak: %w", err)
	}
	pub, err := key.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("ak public key: %w", err)
	}
	return pub, nil
}

// EKCertificate reads the EK certificate from NV (RSA index first, then
// ECC), re-creates the EK from the matching TCG default template under the
// endorsement hierarchy, and checks that the certificate really certifies
// that key. Returns the certificate DER, the EK public key and its kind.
func EKCertificate(open Opener) ([]byte, crypto.PublicKey, EKKind, error) {
	t, err := open()
	if err != nil {
		return nil, nil, 0, err
	}
	defer func() { _ = t.Close() }()

	der, kind, err := readEKCertificate(t)
	if err != nil {
		return nil, nil, 0, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("parse ek certificate: %w", err)
	}

	ek, err := createEK(t, kind)
	if err != nil {
		return nil, nil, 0, err
	}
	flush(t, ek.handle)

	certKey, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !certKey.Equal(ek.public) {
		return nil, nil, 0, fmt.Errorf("ek certificate (%s) does not certify the %s EK this TPM derives", kind, kind)
	}
	return der, ek.public, kind, nil
}

// readEKCertificate finds the first defined EK certificate index and reads
// it in TPM2_PT_NV_BUFFER_MAX chunks. Any zero padding after the DER
// SEQUENCE is stripped.
func readEKCertificate(t transport.TPM) ([]byte, EKKind, error) {
	candidates := []struct {
		index tpm2.TPMHandle
		kind  EKKind
	}{{nvEKCertRSA, EKRSA}, {nvEKCertECC, EKECC}}

	chunk := nvBufferMax(t)
	for _, c := range candidates {
		pub, err := tpm2.NVReadPublic{NVIndex: c.index}.Execute(t)
		if err != nil {
			continue // index not defined on this TPM
		}
		nvPub, err := pub.NVPublic.Contents()
		if err != nil {
			return nil, 0, fmt.Errorf("nv public 0x%08x: %w", uint32(c.index), err)
		}
		raw, err := nvReadAll(t, tpm2.NamedHandle{Handle: c.index, Name: pub.NVName}, int(nvPub.DataSize), chunk)
		if err != nil {
			return nil, 0, fmt.Errorf("read ek certificate 0x%08x: %w", uint32(c.index), err)
		}
		der, err := trimDER(raw)
		if err != nil {
			return nil, 0, fmt.Errorf("ek certificate 0x%08x: %w", uint32(c.index), err)
		}
		return der, c.kind, nil
	}
	return nil, 0, errors.New("no ek certificate in nv (0x01C00002 or 0x01C0000A)")
}

// nvBufferMax asks the TPM how much one NV read may return.
func nvBufferMax(t transport.TPM) int {
	rsp, err := tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTNVBufferMax),
		PropertyCount: 1,
	}.Execute(t)
	if err != nil {
		return defaultNVBufferMax
	}
	props, err := rsp.CapabilityData.Data.TPMProperties()
	if err != nil || len(props.TPMProperty) == 0 || props.TPMProperty[0].Property != tpm2.TPMPTNVBufferMax ||
		props.TPMProperty[0].Value == 0 {
		return defaultNVBufferMax
	}
	return int(props.TPMProperty[0].Value)
}

// nvReadAll reads size bytes of an owner-readable index chunk by chunk.
func nvReadAll(t transport.TPM, index tpm2.NamedHandle, size, chunk int) ([]byte, error) {
	out := make([]byte, 0, size)
	for off := 0; off < size; off += chunk {
		n := min(chunk, size-off)
		rsp, err := tpm2.NVRead{
			AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    index,
			Size:       uint16(n),
			Offset:     uint16(off),
		}.Execute(t)
		if err != nil {
			return nil, err
		}
		if len(rsp.Data.Buffer) != n {
			return nil, fmt.Errorf("short nv read: %d of %d bytes at %d", len(rsp.Data.Buffer), n, off)
		}
		out = append(out, rsp.Data.Buffer...)
	}
	return out, nil
}

// trimDER cuts raw down to the single DER SEQUENCE at its start; NV indices
// are often larger than the certificate and zero-padded.
func trimDER(raw []byte) ([]byte, error) {
	const (
		tagSequence  = 0x30
		longFormFlag = 0x80
		longFormMask = 0x7f
	)
	if len(raw) < tpm2bSizeLen || raw[0] != tagSequence {
		return nil, errors.New("not a DER SEQUENCE")
	}
	hdr := 2
	length := int(raw[1])
	if raw[1]&longFormFlag != 0 {
		n := int(raw[1] & longFormMask)
		if n == 0 || n > 4 || len(raw) < hdr+n {
			return nil, errors.New("bad DER length")
		}
		length = 0
		for _, b := range raw[hdr : hdr+n] {
			length = length<<8 | int(b)
		}
		hdr += n
	}
	if len(raw) < hdr+length {
		return nil, fmt.Errorf("truncated DER: %d of %d bytes", len(raw), hdr+length)
	}
	return bytes.Clone(raw[:hdr+length]), nil
}

// ekObject is a created EK primary.
type ekObject struct {
	handle tpm2.TPMHandle
	name   tpm2.TPM2BName
	public crypto.PublicKey
}

// createEK derives the EK primary from the TCG default template (TCG EK
// Credential Profile B.3 for RSA-2048, B.4 for ECC P-256: adminWithPolicy,
// the PolicySecret(RH_ENDORSEMENT) authPolicy, unique filled with zeros).
func createEK(t transport.TPM, kind EKKind) (*ekObject, error) {
	var tmpl tpm2.TPMTPublic
	switch kind {
	case EKRSA:
		tmpl = tpm2.RSAEKTemplate
	case EKECC:
		tmpl = tpm2.ECCEKTemplate
	default:
		return nil, fmt.Errorf("unknown ek kind %d", int(kind))
	}
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHEndorsement, Auth: tpm2.PasswordAuth(nil)},
		InPublic:      tpm2.New2B(tmpl),
	}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("create %s ek: %w", kind, err)
	}
	pub, err := rsp.OutPublic.Contents()
	if err != nil {
		flush(t, rsp.ObjectHandle)
		return nil, fmt.Errorf("ek public area: %w", err)
	}
	public, err := tpm2.Pub(*pub)
	if err != nil {
		flush(t, rsp.ObjectHandle)
		return nil, fmt.Errorf("ek public key: %w", err)
	}
	return &ekObject{handle: rsp.ObjectHandle, name: rsp.Name, public: public}, nil
}

// ekPolicy satisfies the TCG EK authPolicy: TPM2_PolicySecret with the
// endorsement hierarchy's (empty) auth.
func ekPolicy(t transport.TPM, handle tpm2.TPMISHPolicy, nonceTPM tpm2.TPM2BNonce) error {
	_, err := tpm2.PolicySecret{
		AuthHandle:    tpm2.AuthHandle{Handle: tpm2.TPMRHEndorsement, Auth: tpm2.PasswordAuth(nil)},
		PolicySession: handle,
		NonceTPM:      nonceTPM,
	}.Execute(t)
	return err
}

// ActivateCredential recovers the RA's secret from a credential-activation
// challenge (docs/ATTESTATION.md §3). The blob is the TPM2B_ID_OBJECT and
// the secret the TPM2B_ENCRYPTED_SECRET exactly as go-tpm's
// credactivation.Generate returns them (2-byte size prefix included); the
// prefixes are checked and stripped because go-tpm's direct API takes the
// inner bytes. The EK's authPolicy is met with a policy session running
// PolicySecret on the endorsement hierarchy.
func ActivateCredential(
	open Opener, akPEM []byte, kind EKKind, credentialBlob, encryptedSecret []byte,
) ([]byte, error) {
	blob, err := stripTPM2B(credentialBlob)
	if err != nil {
		return nil, fmt.Errorf("credential blob: %w", err)
	}
	secret, err := stripTPM2B(encryptedSecret)
	if err != nil {
		return nil, fmt.Errorf("encrypted secret: %w", err)
	}
	ak, err := keyfile.Decode(akPEM)
	if err != nil {
		return nil, fmt.Errorf("decode ak: %w", err)
	}

	t, err := open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = t.Close() }()

	akHandle, err := loadUnderSRK(t, ak)
	if err != nil {
		return nil, fmt.Errorf("load ak: %w", err)
	}
	defer flush(t, akHandle.Handle)

	ek, err := createEK(t, kind)
	if err != nil {
		return nil, err
	}
	defer flush(t, ek.handle)

	rsp, err := tpm2.ActivateCredential{
		ActivateHandle: tpm2.AuthHandle{Handle: akHandle.Handle, Name: akHandle.Name, Auth: tpm2.PasswordAuth(nil)},
		KeyHandle: tpm2.AuthHandle{
			Handle: ek.handle,
			Name:   ek.name,
			Auth:   tpm2.Policy(tpm2.TPMAlgSHA256, 16, ekPolicy),
		},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: blob},
		Secret:         tpm2.TPM2BEncryptedSecret{Buffer: secret},
	}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("activate credential: %w", err)
	}
	return bytes.Clone(rsp.CertInfo.Buffer), nil
}

// stripTPM2B checks the 2-byte big-endian size prefix of a TPM2B structure
// and returns the inner bytes.
func stripTPM2B(b []byte) ([]byte, error) {
	if len(b) < tpm2bSizeLen {
		return nil, errors.New("shorter than a TPM2B size prefix")
	}
	if n := int(binary.BigEndian.Uint16(b)); n != len(b)-tpm2bSizeLen {
		return nil, fmt.Errorf("TPM2B size %d does not match %d payload bytes", n, len(b)-tpm2bSizeLen)
	}
	return b[tpm2bSizeLen:], nil
}

// loadUnderSRK re-derives the SRK, loads key under it and flushes the SRK
// again, leaving one transient object.
func loadUnderSRK(t transport.TPMCloser, key *keyfile.TPMKey) (*tpm2.NamedHandle, error) {
	handles, err := loadAllUnderSRK(t, key)
	if err != nil {
		return nil, err
	}
	return handles[0], nil
}

// loadAllUnderSRK loads every key (they must share the parent) under one
// SRK instance and flushes the SRK before returning.
func loadAllUnderSRK(t transport.TPMCloser, keys ...*keyfile.TPMKey) ([]*tpm2.NamedHandle, error) {
	sess := keyfile.NewTPMSession(t)
	parent := keys[0].Parent
	srk, err := keyfile.GetParentHandle(sess, parent, nil /* ownerAuth */)
	if err != nil {
		return nil, fmt.Errorf("create srk: %w", err)
	}
	defer sess.FlushHandle()

	out := make([]*tpm2.NamedHandle, 0, len(keys))
	for _, key := range keys {
		if key.Parent != parent {
			flushAll(t, out)
			return nil, fmt.Errorf("keys have different parents (0x%08x vs 0x%08x)", uint32(parent), uint32(key.Parent))
		}
		h, err := keyfile.LoadKeyWithParent(sess, *srk, key)
		if err != nil {
			flushAll(t, out)
			return nil, err
		}
		out = append(out, &tpm2.NamedHandle{Handle: h.Handle, Name: h.Name})
	}
	return out, nil
}

// Certify runs TPM2_Certify(leaf, AK, qualifyingData) with an ECDSA/SHA-256
// scheme and returns the statement material. The leaf's PIN goes in
// leafAuth (nil for a no-auth key); the AK has no auth. PubArea is the
// leaf's TPMT_PUBLIC as stored in the blob, which is the marshaled form the
// TPM emitted at Create and whose Name TPM2_Certify attests.
func Certify(open Opener, leafPEM, leafAuth, akPEM, qualifyingData []byte) (*CertifyResult, error) {
	if len(qualifyingData) > maxQualifyingData {
		return nil, fmt.Errorf("qualifying data is %d bytes, max %d", len(qualifyingData), maxQualifyingData)
	}
	leaf, err := keyfile.Decode(leafPEM)
	if err != nil {
		return nil, fmt.Errorf("decode leaf: %w", err)
	}
	ak, err := keyfile.Decode(akPEM)
	if err != nil {
		return nil, fmt.Errorf("decode ak: %w", err)
	}

	t, err := open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = t.Close() }()

	handles, err := loadAllUnderSRK(t, leaf, ak)
	if err != nil {
		return nil, fmt.Errorf("load keys: %w", err)
	}
	defer flushAll(t, handles)
	leafHandle, akHandle := handles[0], handles[1]

	rsp, err := tpm2.Certify{
		ObjectHandle: tpm2.AuthHandle{
			Handle: leafHandle.Handle, Name: leafHandle.Name, Auth: tpm2.PasswordAuth(leafAuth),
		},
		SignHandle:     tpm2.AuthHandle{Handle: akHandle.Handle, Name: akHandle.Name, Auth: tpm2.PasswordAuth(nil)},
		QualifyingData: tpm2.TPM2BData{Buffer: qualifyingData},
		InScheme:       ecdsaSHA256Scheme(),
	}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("tpm certify: %w", err)
	}
	sig, err := keyfile.EncodeSignatureASN1(&rsp.Signature)
	if err != nil {
		return nil, fmt.Errorf("encode certify signature: %w", err)
	}
	return &CertifyResult{
		CertInfo: bytes.Clone(rsp.CertifyInfo.Bytes()),
		Sig:      sig,
		PubArea:  bytes.Clone(leaf.Pubkey.Bytes()),
	}, nil
}

func flush(t transport.TPM, h tpm2.TPMHandle) {
	_, _ = tpm2.FlushContext{FlushHandle: h}.Execute(t)
}

func flushAll(t transport.TPM, handles []*tpm2.NamedHandle) {
	for _, h := range handles {
		flush(t, h.Handle)
	}
}
