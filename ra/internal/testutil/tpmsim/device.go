// Package tpmsim provisions a software TPM (go-tpm-tools' reference
// simulator, in-process) the way the Linux agent provisions a real one, and
// drives the TPM 2.0 commands the RA's tests need: TPM2_Certify with a key
// authorization, TPM2_ActivateCredential against the RA's privacy-CA
// challenge, and TPM2_Sign for CSRs. A VendorCA plays the TPM manufacturer.
// Test-only; needs cgo (the simulator links libcrypto).
package tpmsim

import (
	"crypto"
	"crypto/ecdsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Key is a loaded TPM object.
type Key struct {
	Handle tpm2.TPMHandle
	Name   tpm2.TPM2BName
	Public tpm2.TPMTPublic
	// PubArea is the TPMT_PUBLIC as the TPM returned it, no size prefix —
	// what goes on the wire as pubArea / ak_pub.
	PubArea []byte
}

// Device is a provisioned simulator: an RSA-2048 EK from the TCG default
// template under the endorsement hierarchy (the profile real vendors
// certify, NV 0x01C00002), an ECC P-256 SRK, a restricted signing ECC P-256
// AK and an unrestricted ECC P-256 leaf under the SRK. The leaf's
// attributes copy go-tpm-keyfiles' NewLoadableKey (sign|decrypt, NULL
// scheme), which is what the Linux agent creates.
type Device struct {
	tpm  transport.TPMCloser
	srk  tpm2.NamedHandle
	EK   Key
	AK   Key
	Leaf Key
}

// nonceSize is the session nonce length for policy sessions.
const nonceSize = 16

// New starts a simulator and provisions it. Close releases it.
func New() (*Device, error) {
	sim, err := simulator.Get()
	if err != nil {
		return nil, fmt.Errorf("tpmsim: start simulator: %w", err)
	}
	d := &Device{tpm: transport.FromReadWriteCloser(sim)}
	if err := d.provision(); err != nil {
		_ = d.tpm.Close()
		return nil, err
	}
	return d, nil
}

// Close shuts the simulator down.
func (d *Device) Close() error { return d.tpm.Close() }

// TPM exposes the transport for tests that need extra commands.
func (d *Device) TPM() transport.TPM { return d.tpm }

// provision keeps within the reference simulator's three transient object
// slots: the SRK's children are created and loaded first, the SRK is
// flushed (loaded objects do not need their parent), and the EK takes the
// last slot. Resident afterwards: AK, leaf, EK.
func (d *Device) provision() error {
	srk, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(d.tpm)
	if err != nil {
		return fmt.Errorf("tpmsim: create srk: %w", err)
	}
	d.srk = tpm2.NamedHandle{Handle: srk.ObjectHandle, Name: srk.Name}

	if d.AK, err = d.createUnderSRK(AKTemplate()); err != nil {
		return fmt.Errorf("tpmsim: create ak: %w", err)
	}
	if d.Leaf, err = d.createUnderSRK(LeafTemplate()); err != nil {
		return fmt.Errorf("tpmsim: create leaf: %w", err)
	}
	if _, err = (tpm2.FlushContext{FlushHandle: d.srk.Handle}).Execute(d.tpm); err != nil {
		return fmt.Errorf("tpmsim: flush srk: %w", err)
	}

	ek, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(tpm2.RSAEKTemplate),
	}.Execute(d.tpm)
	if err != nil {
		return fmt.Errorf("tpmsim: create ek: %w", err)
	}
	if d.EK, err = keyFrom(ek.ObjectHandle, ek.Name, ek.OutPublic); err != nil {
		return err
	}
	return nil
}

// createUnderSRK runs TPM2_Create + TPM2_Load under the SRK.
func (d *Device) createUnderSRK(template tpm2.TPMTPublic) (Key, error) {
	created, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: d.srk.Handle, Name: d.srk.Name, Auth: tpm2.PasswordAuth(nil)},
		InPublic:     tpm2.New2B(template),
	}.Execute(d.tpm)
	if err != nil {
		return Key{}, fmt.Errorf("create: %w", err)
	}
	loaded, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{Handle: d.srk.Handle, Name: d.srk.Name, Auth: tpm2.PasswordAuth(nil)},
		InPrivate:    created.OutPrivate,
		InPublic:     created.OutPublic,
	}.Execute(d.tpm)
	if err != nil {
		return Key{}, fmt.Errorf("load: %w", err)
	}
	return keyFrom(loaded.ObjectHandle, loaded.Name, created.OutPublic)
}

func keyFrom(handle tpm2.TPMHandle, name tpm2.TPM2BName, pub tpm2.TPM2BPublic) (Key, error) {
	contents, err := pub.Contents()
	if err != nil {
		return Key{}, fmt.Errorf("tpmsim: public area: %w", err)
	}
	return Key{Handle: handle, Name: name, Public: *contents, PubArea: pub.Bytes()}, nil
}

// AKTemplate is a restricted signing ECC P-256 key with the ECDSA/SHA-256
// scheme: what docs/ATTESTATION.md §3 registers.
func AKTemplate() tpm2.TPMTPublic {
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
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
			Scheme: tpm2.TPMTECCScheme{
				Scheme: tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA,
					&tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
			CurveID: tpm2.TPMECCNistP256,
			KDF:     tpm2.TPMTKDFScheme{Scheme: tpm2.TPMAlgNull},
		}),
	}
}

// LeafTemplate is the agent's signing key: ECC P-256, sign|decrypt with a
// NULL scheme (go-tpm-keyfiles NewLoadableKey), never restricted.
func LeafTemplate() tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			Decrypt:             true,
			SignEncrypt:         true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
			Scheme:    tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgNull},
			CurveID:   tpm2.TPMECCNistP256,
			KDF:       tpm2.TPMTKDFScheme{Scheme: tpm2.TPMAlgNull},
		}),
	}
}

// PublicKey converts a key's public area.
func (k Key) PublicKey() (crypto.PublicKey, error) {
	pub, err := tpm2.Pub(k.Public)
	if err != nil {
		return nil, fmt.Errorf("tpmsim: public key: %w", err)
	}
	return pub, nil
}

// Certify runs TPM2_Certify over the leaf with the AK and returns certInfo
// (TPMS_ATTEST, no size prefix) and the signature as ASN.1 DER
// ECDSA-Sig-Value — the two tpm-statement fields (docs/ATTESTATION.md §1.1).
func (d *Device) Certify(qualifyingData []byte) ([]byte, []byte, error) {
	return d.CertifyKey(d.Leaf, qualifyingData)
}

// CertifyKey is Certify over an arbitrary loaded key.
func (d *Device) CertifyKey(key Key, qualifyingData []byte) ([]byte, []byte, error) {
	rsp, err := tpm2.Certify{
		ObjectHandle:   tpm2.AuthHandle{Handle: key.Handle, Name: key.Name, Auth: tpm2.PasswordAuth(nil)},
		SignHandle:     tpm2.AuthHandle{Handle: d.AK.Handle, Name: d.AK.Name, Auth: tpm2.PasswordAuth(nil)},
		QualifyingData: tpm2.TPM2BData{Buffer: qualifyingData},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}.Execute(d.tpm)
	if err != nil {
		return nil, nil, fmt.Errorf("tpmsim: certify: %w", err)
	}
	sig, err := ECDSASignatureDER(&rsp.Signature)
	if err != nil {
		return nil, nil, err
	}
	return rsp.CertifyInfo.Bytes(), sig, nil
}

// ECDSASignatureDER re-encodes a TPMT_SIGNATURE's ECDSA R/S as the ASN.1 DER
// ECDSA-Sig-Value crypto/x509 and crypto/ecdsa expect.
func ECDSASignatureDER(sig *tpm2.TPMTSignature) ([]byte, error) {
	ecc, err := sig.Signature.ECDSA()
	if err != nil {
		return nil, fmt.Errorf("tpmsim: signature is not ECDSA: %w", err)
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{
		R: new(big.Int).SetBytes(ecc.SignatureR.Buffer),
		S: new(big.Int).SetBytes(ecc.SignatureS.Buffer),
	})
	if err != nil {
		return nil, fmt.Errorf("tpmsim: encode signature: %w", err)
	}
	return der, nil
}

// ActivateCredential recovers the secret from a privacy-CA challenge. Both
// inputs are the TPM2B forms (size prefix included) exactly as the RA sends
// them (docs/ATTESTATION.md §3). The EK is authorized with the TCG EK
// policy: PolicySecret on the endorsement hierarchy.
func (d *Device) ActivateCredential(credentialBlob, encryptedSecret []byte) ([]byte, error) {
	credBlob, err := tpm2.Unmarshal[tpm2.TPM2BIDObject](credentialBlob)
	if err != nil {
		return nil, fmt.Errorf("tpmsim: credential_blob: %w", err)
	}
	secret, err := tpm2.Unmarshal[tpm2.TPM2BEncryptedSecret](encryptedSecret)
	if err != nil {
		return nil, fmt.Errorf("tpmsim: encrypted_secret: %w", err)
	}
	rsp, err := tpm2.ActivateCredential{
		ActivateHandle: tpm2.AuthHandle{Handle: d.AK.Handle, Name: d.AK.Name, Auth: tpm2.PasswordAuth(nil)},
		KeyHandle: tpm2.AuthHandle{
			Handle: d.EK.Handle,
			Name:   d.EK.Name,
			Auth:   tpm2.Policy(tpm2.TPMAlgSHA256, nonceSize, ekPolicy),
		},
		CredentialBlob: *credBlob,
		Secret:         *secret,
	}.Execute(d.tpm)
	if err != nil {
		return nil, fmt.Errorf("tpmsim: activate credential: %w", err)
	}
	return rsp.CertInfo.Buffer, nil
}

// ekPolicy satisfies the TCG default EK authPolicy.
func ekPolicy(t transport.TPM, handle tpm2.TPMISHPolicy, nonceTPM tpm2.TPM2BNonce) error {
	_, err := tpm2.PolicySecret{
		AuthHandle:    tpm2.AuthHandle{Handle: tpm2.TPMRHEndorsement, Auth: tpm2.PasswordAuth(nil)},
		PolicySession: handle,
		NonceTPM:      nonceTPM,
	}.Execute(t)
	return err
}

// Signer is a crypto.Signer over the leaf, for CSRs.
func (d *Device) Signer() (crypto.Signer, error) {
	pub, err := d.Leaf.PublicKey()
	if err != nil {
		return nil, err
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("tpmsim: leaf is not an ECDSA key")
	}
	return &leafSigner{d: d, pub: ec}, nil
}

type leafSigner struct {
	d   *Device
	pub *ecdsa.PublicKey
}

// Public implements crypto.Signer.
func (s *leafSigner) Public() crypto.PublicKey { return s.pub }

// Sign runs TPM2_Sign (ECDSA/SHA-256) over an externally computed digest.
func (s *leafSigner) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	rsp, err := tpm2.Sign{
		KeyHandle: tpm2.AuthHandle{Handle: s.d.Leaf.Handle, Name: s.d.Leaf.Name, Auth: tpm2.PasswordAuth(nil)},
		Digest:    tpm2.TPM2BDigest{Buffer: digest},
		InScheme: tpm2.TPMTSigScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: tpm2.TPMAlgSHA256}),
		},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck},
	}.Execute(s.d.tpm)
	if err != nil {
		return nil, fmt.Errorf("tpmsim: sign: %w", err)
	}
	return ECDSASignatureDER(&rsp.Signature)
}
