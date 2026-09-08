//go:build windows

// Package cngstore wraps the Windows CNG/NCrypt calls nailed needs to keep a
// non-exportable P-256 signing key in the TPM via the Microsoft Platform Crypto
// Provider, and to sign with it. The key is identified by a persistent
// container name; nothing leaves the TPM in the clear.
//
// The NCrypt call patterns (argument ordering, the two-call size protocol, the
// ECC public blob layout) are transcribed from google/certtostore, which has
// production-tested bindings, but the workflow here is our own: a single
// identity by container name, no PIN, ready for in-TPM attestation later.
package cngstore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// ProviderPlatform is the TPM-backed key storage provider.
	ProviderPlatform = "Microsoft Platform Crypto Provider"
	// DefaultKeyName is the persistent container holding the nailed identity.
	DefaultKeyName = "nailed-identity"

	algECDSAP256 = "ECDSA_P256"

	ncryptOverwriteKey     = 0x80       // NCRYPT_OVERWRITE_KEY_FLAG
	ncryptAllowSigningFlag = 0x2        // NCRYPT_ALLOW_SIGNING_FLAG
	nCryptImplHardwareFlag = 0x1        // NCRYPT_IMPL_HARDWARE_FLAG
	ecdsaP256Magic         = 0x31534345 // BCRYPT_ECDSA_PUBLIC_P256_MAGIC

	nteBadKeyset = 0x80090016 // key container not found

	// Prefix byte for an uncompressed elliptic-curve point (0x04 || X || Y),
	// per SEC 1 §2.3.3.
	uncompressedPointTag = 0x04
)

var (
	nCrypt = windows.NewLazySystemDLL("ncrypt.dll")

	procOpenStorageProvider = nCrypt.NewProc("NCryptOpenStorageProvider")
	procCreatePersistedKey  = nCrypt.NewProc("NCryptCreatePersistedKey")
	procFinalizeKey         = nCrypt.NewProc("NCryptFinalizeKey")
	procOpenKey             = nCrypt.NewProc("NCryptOpenKey")
	procExportKey           = nCrypt.NewProc("NCryptExportKey")
	procSignHash            = nCrypt.NewProc("NCryptSignHash")
	procSetProperty         = nCrypt.NewProc("NCryptSetProperty")
	procGetProperty         = nCrypt.NewProc("NCryptGetProperty")
	procDeleteKey           = nCrypt.NewProc("NCryptDeleteKey")
	procFreeObject          = nCrypt.NewProc("NCryptFreeObject")

	bcryptECCPublicBlob = wide("ECCPUBLICBLOB")
)

func wide(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s)
	return p
}

func freeObject(h uintptr) {
	if h != 0 {
		// Best-effort cleanup: the handle is going out of scope either way,
		// and there is nothing actionable to do with a failure here.
		_, _, _ = procFreeObject.Call(h)
	}
}

// nteStatus renders an NTSTATUS-style return code from NCrypt.
func nteStatus(r uintptr) string {
	code := uint32(r)
	if name, ok := nteNames[code]; ok {
		return fmt.Sprintf("%s (%#x)", name, code)
	}
	return fmt.Sprintf("%#x", code)
}

var nteNames = map[uint32]string{
	0x80090016: "NTE_BAD_KEYSET",
	0x80090009: "NTE_BAD_FLAGS",
	0x80090029: "NTE_NOT_SUPPORTED",
	0x8009000F: "NTE_EXISTS",
	0x80090011: "NTE_NOT_FOUND",
	0x80090026: "NTE_INVALID_HANDLE",
}

func openProvider() (uintptr, error) {
	var prov uintptr
	r, _, _ := procOpenStorageProvider.Call(
		uintptr(unsafe.Pointer(&prov)),
		uintptr(unsafe.Pointer(wide(ProviderPlatform))),
		0)
	if r != 0 {
		return 0, fmt.Errorf("NCryptOpenStorageProvider(%q): %s", ProviderPlatform, nteStatus(r))
	}
	return prov, nil
}

func openKey(prov uintptr, name string) (uintptr, error) {
	var kh uintptr
	r, _, _ := procOpenKey.Call(
		prov,
		uintptr(unsafe.Pointer(&kh)),
		uintptr(unsafe.Pointer(wide(name))),
		0, // dwLegacyKeySpec
		0) // flags
	if r != 0 {
		return 0, fmt.Errorf("NCryptOpenKey(%q): %s", name, nteStatus(r))
	}
	return kh, nil
}

// Generate creates a non-exportable P-256 signing key in the TPM under name.
// It fails if the container exists unless force is set.
func Generate(name string, force bool) error {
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
		uintptr(unsafe.Pointer(wide(algECDSAP256))),
		uintptr(unsafe.Pointer(wide(name))),
		0, // dwLegacyKeySpec (unused)
		flags)
	if r != 0 {
		return fmt.Errorf("NCryptCreatePersistedKey: %s", nteStatus(r))
	}
	defer freeObject(kh)

	// Restrict the key to signing; properties must be set before finalize.
	usage := uint32(ncryptAllowSigningFlag)
	r, _, _ = procSetProperty.Call(
		kh,
		uintptr(unsafe.Pointer(wide("Key Usage"))),
		uintptr(unsafe.Pointer(&usage)),
		unsafe.Sizeof(usage),
		0)
	if r != 0 {
		return fmt.Errorf("NCryptSetProperty(Key Usage): %s", nteStatus(r))
	}

	r, _, _ = procFinalizeKey.Call(kh, 0)
	if r != 0 {
		return fmt.Errorf("NCryptFinalizeKey: %s", nteStatus(r))
	}
	return nil
}

// Exists reports whether a key container with name is present.
func Exists(name string) (bool, error) {
	prov, err := openProvider()
	if err != nil {
		return false, err
	}
	defer freeObject(prov)

	var kh uintptr
	r, _, _ := procOpenKey.Call(
		prov,
		uintptr(unsafe.Pointer(&kh)),
		uintptr(unsafe.Pointer(wide(name))),
		0, 0)
	if r == 0 {
		freeObject(kh)
		return true, nil
	}
	if uint32(r) == nteBadKeyset {
		return false, nil
	}
	return false, fmt.Errorf("NCryptOpenKey(%q): %s", name, nteStatus(r))
}

// HardwareBacked reports whether the key really lives in hardware (the TPM),
// via NCRYPT_IMPL_TYPE_PROPERTY. This is the Windows analog of confirming the
// key is in the TPM rather than a software provider.
func HardwareBacked(name string) (bool, error) {
	prov, err := openProvider()
	if err != nil {
		return false, err
	}
	defer freeObject(prov)
	kh, err := openKey(prov, name)
	if err != nil {
		return false, err
	}
	defer freeObject(kh)

	// NCRYPT_IMPL_TYPE_PROPERTY is a provider property for the PCP: a key
	// handle answers NTE_NOT_SUPPORTED (Windows 11 25H2), the provider
	// NCRYPT_IMPL_HARDWARE_FLAG. The key is opened only to confirm it exists.
	var impl, size uint32
	r, _, _ := procGetProperty.Call(
		prov,
		uintptr(unsafe.Pointer(wide("Impl Type"))),
		uintptr(unsafe.Pointer(&impl)),
		unsafe.Sizeof(impl),
		uintptr(unsafe.Pointer(&size)),
		0)
	if r != 0 {
		return false, fmt.Errorf("NCryptGetProperty(Impl Type): %s", nteStatus(r))
	}
	return impl&nCryptImplHardwareFlag != 0, nil
}

// PublicKey returns the public key of the named container.
func PublicKey(name string) (*ecdsa.PublicKey, error) {
	prov, err := openProvider()
	if err != nil {
		return nil, err
	}
	defer freeObject(prov)
	kh, err := openKey(prov, name)
	if err != nil {
		return nil, err
	}
	defer freeObject(kh)

	blob, err := exportPublic(kh)
	if err != nil {
		return nil, err
	}
	return parseECCPublicBlob(blob)
}

func exportPublic(kh uintptr) ([]byte, error) {
	var size uint32
	r, _, _ := procExportKey.Call(
		kh, 0,
		uintptr(unsafe.Pointer(bcryptECCPublicBlob)),
		0, 0, 0,
		uintptr(unsafe.Pointer(&size)), 0)
	if r != 0 {
		return nil, fmt.Errorf("NCryptExportKey(size): %s", nteStatus(r))
	}
	buf := make([]byte, size)
	r, _, _ = procExportKey.Call(
		kh, 0,
		uintptr(unsafe.Pointer(bcryptECCPublicBlob)),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(size),
		uintptr(unsafe.Pointer(&size)), 0)
	if r != 0 {
		return nil, fmt.Errorf("NCryptExportKey: %s", nteStatus(r))
	}
	return buf[:size], nil
}

// parseECCPublicBlob decodes a BCRYPT_ECCKEY_BLOB (header {Magic, Key} then X,
// Y) into the SEC 1 uncompressed point format (0x04 || X || Y) that
// ecdsa.ParseUncompressedPublicKey expects.
func parseECCPublicBlob(buf []byte) (*ecdsa.PublicKey, error) {
	var header struct{ Magic, Key uint32 }
	rd := bytes.NewReader(buf)
	if err := binary.Read(rd, binary.LittleEndian, &header); err != nil {
		return nil, fmt.Errorf("read ECC blob header: %w", err)
	}
	if header.Magic != ecdsaP256Magic {
		return nil, fmt.Errorf("unexpected ECC blob magic %#x (want P-256)", header.Magic)
	}
	point := make([]byte, 1+2*header.Key)
	point[0] = uncompressedPointTag
	if _, err := io.ReadFull(rd, point[1:]); err != nil {
		return nil, fmt.Errorf("read coordinates: %w", err)
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, fmt.Errorf("parse ECC public key: %w", err)
	}
	return pub, nil
}

// Delete removes the named key container from the TPM.
func Delete(name string) error {
	prov, err := openProvider()
	if err != nil {
		return err
	}
	defer freeObject(prov)
	kh, err := openKey(prov, name)
	if err != nil {
		return err
	}
	// NCryptDeleteKey frees the handle as well.
	r, _, _ := procDeleteKey.Call(kh, 0)
	if r != 0 {
		return fmt.Errorf("NCryptDeleteKey: %s", nteStatus(r))
	}
	return nil
}

// Signer is a crypto.Signer backed by a TPM key, suitable for CSR creation.
type Signer struct {
	name string
	pub  *ecdsa.PublicKey
}

// NewSigner returns a Signer for the named container.
func NewSigner(name string) (*Signer, error) {
	pub, err := PublicKey(name)
	if err != nil {
		return nil, err
	}
	return &Signer{name: name, pub: pub}, nil
}

// Public implements crypto.Signer.
func (s *Signer) Public() crypto.PublicKey { return s.pub }

// Sign signs a digest with the TPM key, returning an ASN.1 DER ECDSA signature.
// NCryptSignHash yields raw R‖S, which we re-encode to DER for crypto/x509.
func (s *Signer) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	raw, err := signHash(s.name, digest)
	if err != nil {
		return nil, err
	}
	if len(raw)%2 != 0 {
		return nil, fmt.Errorf("unexpected signature length %d", len(raw))
	}
	n := len(raw) / 2
	return asn1.Marshal(struct{ R, S *big.Int }{
		R: new(big.Int).SetBytes(raw[:n]),
		S: new(big.Int).SetBytes(raw[n:]),
	})
}

func signHash(name string, digest []byte) ([]byte, error) {
	prov, err := openProvider()
	if err != nil {
		return nil, err
	}
	defer freeObject(prov)
	kh, err := openKey(prov, name)
	if err != nil {
		return nil, err
	}
	defer freeObject(kh)

	var size uint32
	r, _, _ := procSignHash.Call(
		kh, 0, // NULL padding info for ECDSA
		uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		0, 0,
		uintptr(unsafe.Pointer(&size)), 0)
	if r != 0 {
		return nil, fmt.Errorf("NCryptSignHash(size): %s", nteStatus(r))
	}
	sig := make([]byte, size)
	r, _, _ = procSignHash.Call(
		kh, 0,
		uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		uintptr(unsafe.Pointer(&sig[0])), uintptr(size),
		uintptr(unsafe.Pointer(&size)), 0)
	if r != 0 {
		return nil, fmt.Errorf("NCryptSignHash: %s", nteStatus(r))
	}
	return sig[:size], nil
}
