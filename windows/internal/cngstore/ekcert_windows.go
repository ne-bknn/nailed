//go:build windows

package cngstore

// The EK certificate for docs/ATTESTATION.md §3 registration, read from the
// TPM's NV storage over TBS the way Windows itself does (Get-
// TpmEndorsementKeyInfo). The provider properties documented for this
// (NCRYPT_PCP_EKCERT_PROPERTY and the *_EKNVCERT variants) answer with eight
// pointer-sized bytes on Windows 11 25H2 — README "First run on the test
// VM" — so they are only a last resort, and only when they parse.

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/windowstpm"
)

const (
	// TCG EK Credential Profile, low range: the RSA-2048 and ECC P-256 EK
	// certificate indices.
	nvEKCertRSA = tpm2.TPMHandle(0x01C00002)
	nvEKCertECC = tpm2.TPMHandle(0x01C0000A)

	// Smallest TPM2_PT_NV_BUFFER_MAX the spec allows: the read chunk when
	// the TPM does not answer the capability query.
	defaultNVBufferMax = 512

	derTagSequence  = 0x30
	derLongFormFlag = 0x80
	derLongFormMask = 0x7f
	derMaxLengthLen = 4
	derMinLen       = 2
)

// EKCertificate returns the TPM's endorsement key certificate as DER: the
// RSA-2048 one when present (the PCP's EK is RSA, and TPM12_IDACTIVATION
// uses it), otherwise the ECC P-256 one.
func EKCertificate() ([]byte, error) {
	der, nvErr := ekCertificateFromNV()
	if nvErr == nil {
		return der, nil
	}
	der, propErr := ekCertificateFromProvider()
	if propErr == nil {
		return der, nil
	}
	return nil, fmt.Errorf("no EK certificate: %w", errors.Join(nvErr, propErr))
}

func ekCertificateFromNV() ([]byte, error) {
	t, err := windowstpm.Open()
	if err != nil {
		return nil, fmt.Errorf("TBS: %w", err)
	}
	defer func() { _ = t.Close() }()

	chunk := nvBufferMax(t)
	var errs []error
	for _, index := range []tpm2.TPMHandle{nvEKCertRSA, nvEKCertECC} {
		der, err := readNVCertificate(t, index, chunk)
		if err == nil {
			return der, nil
		}
		errs = append(errs, fmt.Errorf("nv 0x%08x: %w", uint32(index), err))
	}
	return nil, errors.Join(errs...)
}

// readNVCertificate reads one EK certificate index and trims it to the DER
// certificate (indices are often larger and zero-padded).
func readNVCertificate(t transport.TPM, index tpm2.TPMHandle, chunk int) ([]byte, error) {
	pub, err := tpm2.NVReadPublic{NVIndex: index}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("not defined: %w", err)
	}
	nvPub, err := pub.NVPublic.Contents()
	if err != nil {
		return nil, fmt.Errorf("nv public: %w", err)
	}
	name := tpm2.NamedHandle{Handle: index, Name: pub.NVName}
	// The TCG profile gives the index AUTHREAD with an empty auth; Windows
	// owns the owner hierarchy, so the index's own auth comes first.
	raw, err := nvReadAll(t, tpm2.AuthHandle{Handle: index, Name: pub.NVName, Auth: tpm2.PasswordAuth(nil)},
		name, int(nvPub.DataSize), chunk)
	if err != nil {
		var ownerErr error
		raw, ownerErr = nvReadAll(t, tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
			name, int(nvPub.DataSize), chunk)
		if ownerErr != nil {
			return nil, fmt.Errorf("read: %w", errors.Join(err, ownerErr))
		}
	}
	der, err := trimDER(raw)
	if err != nil {
		return nil, err
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return nil, fmt.Errorf("not an X.509 certificate: %w", err)
	}
	return der, nil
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

// nvReadAll reads size bytes of index chunk by chunk under auth.
func nvReadAll(t transport.TPM, auth tpm2.AuthHandle, index tpm2.NamedHandle, size, chunk int) ([]byte, error) {
	out := make([]byte, 0, size)
	for off := 0; off < size; off += chunk {
		n := min(chunk, size-off)
		rsp, err := tpm2.NVRead{
			AuthHandle: auth,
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

// trimDER cuts raw down to the DER SEQUENCE at its start.
func trimDER(raw []byte) ([]byte, error) {
	if len(raw) < derMinLen || raw[0] != derTagSequence {
		return nil, errors.New("not a DER SEQUENCE")
	}
	hdr := derMinLen
	length := int(raw[1])
	if raw[1]&derLongFormFlag != 0 {
		n := int(raw[1] & derLongFormMask)
		if n == 0 || n > derMaxLengthLen || len(raw) < hdr+n {
			return nil, errors.New("bad DER length")
		}
		length = 0
		for _, b := range raw[hdr : hdr+n] {
			length = length<<bitsPerByte | int(b)
		}
		hdr += n
	}
	if len(raw) < hdr+length {
		return nil, fmt.Errorf("truncated DER: %d of %d bytes", len(raw), hdr+length)
	}
	return bytes.Clone(raw[:hdr+length]), nil
}

const bitsPerByte = 8

// ekCertificateFromProvider tries the provider's EK certificate properties,
// accepting an answer only if it is a certificate.
func ekCertificateFromProvider() ([]byte, error) {
	prov, err := openProvider()
	if err != nil {
		return nil, err
	}
	defer freeObject(prov)

	var errs []error
	for _, name := range []string{propPCPEKCert, propPCPEKNVCert, propPCPRSAEKNVCert, propPCPECCEKNVCert} {
		value, err := getProperty(prov, name)
		if err == nil {
			if _, err = x509.ParseCertificate(value); err == nil {
				return value, nil
			}
			err = fmt.Errorf("NCryptGetProperty(%s): %d bytes, not a certificate", name, len(value))
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}
