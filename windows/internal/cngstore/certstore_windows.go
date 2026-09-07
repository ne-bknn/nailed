//go:build windows

package cngstore

// Certificate store integration (README "Phase 2 — cert store"): the issued
// certificate goes into CurrentUser\My and is linked to the TPM key container
// through CERT_KEY_PROV_INFO_PROP_ID, after which Schannel, OpenVPN's
// cryptoapicert and the EAP-TLS supplicant find the key on their own.
//
// The x/sys/windows package already wraps the store calls with typed
// signatures (CertOpenStore, CertEnumCertificatesInStore,
// CertAddCertificateContextToStore, CertDeleteCertificateFromStore, ...);
// those are used as is. The two property calls it lacks are lazy procs in
// the ncrypt style of this package.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	certKeyProvInfoPropID = 2          // CERT_KEY_PROV_INFO_PROP_ID
	cryptENotFound        = 0x80092004 // CRYPT_E_NOT_FOUND: end of enumeration, property absent
	certEncoding          = windows.X509_ASN_ENCODING | windows.PKCS_7_ASN_ENCODING
	storeMy               = "My"
)

var (
	crypt32 = windows.NewLazySystemDLL("crypt32.dll")

	procCertSetCertificateContextProperty = crypt32.NewProc("CertSetCertificateContextProperty")
	procCertGetCertificateContextProperty = crypt32.NewProc("CertGetCertificateContextProperty")
)

// ErrNoCertificate is returned when CurrentUser\My holds no certificate for
// the identity key.
var ErrNoCertificate = errors.New("no certificate for the identity key in CurrentUser\\My")

// cryptKeyProvInfo mirrors CRYPT_KEY_PROV_INFO (wincrypt.h). With provType 0
// the names go straight to NCryptOpenStorageProvider / NCryptOpenKey and
// keySpec is passed through as dwLegacyKeySpec, which is 0 for CNG keys.
type cryptKeyProvInfo struct {
	containerName  *uint16
	provName       *uint16
	provType       uint32
	flags          uint32
	provParamCount uint32
	provParam      unsafe.Pointer // PCRYPT_KEY_PROV_PARAM; must be NULL for CNG
	keySpec        uint32
}

// storeMatch is one certificate in the store that belongs to the identity:
// byKey when its public key is the container's key, otherwise linked to the
// container by CERT_KEY_PROV_INFO only (a stale certificate of a former key).
type storeMatch struct {
	der   []byte
	cert  *x509.Certificate
	byKey bool
}

// ImportCertificate adds der to CurrentUser\My and links it to the TPM key
// container keyName in the Platform Crypto Provider. The certificate's public
// key must equal the container's key. Older certificates of the same
// identity are removed so that the store holds one certificate per identity.
func ImportCertificate(der []byte, keyName string) error {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("parse certificate: %w", err)
	}
	keyPub, err := PublicKey(keyName)
	if err != nil {
		return err
	}
	if !certMatchesKey(cert, keyPub) {
		return errors.New("certificate public key does not match the TPM key")
	}

	store, err := openMyStore()
	if err != nil {
		return err
	}
	defer closeStore(store)

	ctx, err := windows.CertCreateCertificateContext(certEncoding, &der[0], uint32(len(der)))
	if err != nil {
		return fmt.Errorf("CertCreateCertificateContext: %w", err)
	}
	defer freeContext(ctx)

	var stored *windows.CertContext
	err = windows.CertAddCertificateContextToStore(store, ctx, windows.CERT_STORE_ADD_REPLACE_EXISTING, &stored)
	if err != nil {
		return fmt.Errorf("CertAddCertificateContextToStore: %w", err)
	}
	defer freeContext(stored)

	if err = setKeyProvInfo(stored, keyName); err != nil {
		return err
	}
	_, err = deleteMatching(store, keyPub, keyName, der)
	return err
}

// FindCertificate returns the identity's certificate from CurrentUser\My and
// its SHA-1 thumbprint. Certificates whose public key is the container's key
// win; if the key is gone, a certificate still linked to the container by
// CERT_KEY_PROV_INFO is returned instead. Ties go to the latest NotAfter.
func FindCertificate(keyName string) ([]byte, [ThumbprintSize]byte, error) {
	var none [ThumbprintSize]byte
	keyPub, err := optionalPublicKey(keyName)
	if err != nil {
		return nil, none, err
	}
	store, err := openMyStore()
	if err != nil {
		return nil, none, err
	}
	defer closeStore(store)

	var best *storeMatch
	err = forEachCertificate(store, func(ctx *windows.CertContext) (bool, error) {
		m, ok := matchIdentity(ctx, keyPub, keyName)
		if ok && (best == nil || better(m, *best)) {
			best = &m
		}
		return false, nil
	})
	if err != nil {
		return nil, none, err
	}
	if best == nil {
		return nil, none, ErrNoCertificate
	}
	return best.der, ThumbprintOf(best.der), nil
}

// DeleteCertificate removes every certificate of the identity from
// CurrentUser\My and reports how many were removed.
func DeleteCertificate(keyName string) (int, error) {
	keyPub, err := optionalPublicKey(keyName)
	if err != nil {
		return 0, err
	}
	store, err := openMyStore()
	if err != nil {
		return 0, err
	}
	defer closeStore(store)
	return deleteMatching(store, keyPub, keyName, nil)
}

// optionalPublicKey returns the container's key, or nil when the container
// does not exist (a missing key is not an error for store lookups).
func optionalPublicKey(keyName string) (*ecdsa.PublicKey, error) {
	present, err := Exists(keyName)
	if err != nil || !present {
		return nil, err
	}
	return PublicKey(keyName)
}

func certMatchesKey(cert *x509.Certificate, keyPub *ecdsa.PublicKey) bool {
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	return ok && pub.Equal(keyPub)
}

// better prefers key matches over link-only matches, then the later NotAfter.
func better(a, b storeMatch) bool {
	if a.byKey != b.byKey {
		return a.byKey
	}
	return a.cert.NotAfter.After(b.cert.NotAfter)
}

// matchIdentity decides whether the certificate in ctx belongs to the
// identity, by public key or by its CERT_KEY_PROV_INFO link.
func matchIdentity(ctx *windows.CertContext, keyPub *ecdsa.PublicKey, keyName string) (storeMatch, bool) {
	der := certificateDER(ctx)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return storeMatch{}, false // not ours to interpret
	}
	if keyPub != nil && certMatchesKey(cert, keyPub) {
		return storeMatch{der: der, cert: cert, byKey: true}, true
	}
	container, provider, linked, err := readKeyProvInfo(ctx)
	if err == nil && linked && container == keyName && provider == ProviderPlatform {
		return storeMatch{der: der, cert: cert, byKey: false}, true
	}
	return storeMatch{}, false
}

// deleteMatching removes the identity's certificates except the one equal
// to keep (nil keeps nothing) and returns the number deleted.
func deleteMatching(store windows.Handle, keyPub *ecdsa.PublicKey, keyName string, keep []byte) (int, error) {
	deleted := 0
	err := forEachCertificate(store, func(ctx *windows.CertContext) (bool, error) {
		m, ok := matchIdentity(ctx, keyPub, keyName)
		if !ok || (keep != nil && bytes.Equal(m.der, keep)) {
			return false, nil
		}
		// CertDeleteCertificateFromStore frees the context it is given, so
		// delete a duplicate and keep enumerating with the original
		// (the pattern from the crypt32 documentation).
		if err := windows.CertDeleteCertificateFromStore(windows.CertDuplicateCertificateContext(ctx)); err != nil {
			return true, fmt.Errorf("CertDeleteCertificateFromStore: %w", err)
		}
		deleted++
		return false, nil
	})
	return deleted, err
}

func openMyStore() (windows.Handle, error) {
	name := wide(storeMy)
	h, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0,
		windows.CERT_SYSTEM_STORE_CURRENT_USER, uintptr(unsafe.Pointer(name)))
	runtime.KeepAlive(name)
	if err != nil {
		return 0, fmt.Errorf("CertOpenStore(CurrentUser\\My): %w", err)
	}
	return h, nil
}

func closeStore(h windows.Handle) {
	// Best effort, as with freeObject: contexts are released independently.
	_ = windows.CertCloseStore(h, 0)
}

func freeContext(ctx *windows.CertContext) {
	if ctx != nil {
		_ = windows.CertFreeCertificateContext(ctx)
	}
}

// certificateDER copies the encoded certificate out of a context.
func certificateDER(ctx *windows.CertContext) []byte {
	return bytes.Clone(unsafe.Slice(ctx.EncodedCert, ctx.Length))
}

// forEachCertificate walks CurrentUser\My. The context handed to fn is valid
// only during the call; CertEnumCertificatesInStore frees the previous one.
// Returning stop from fn ends the walk early.
func forEachCertificate(store windows.Handle, fn func(ctx *windows.CertContext) (bool, error)) error {
	var ctx *windows.CertContext
	for {
		next, err := windows.CertEnumCertificatesInStore(store, ctx)
		if err != nil {
			if isEndOfStore(err) {
				return nil
			}
			return fmt.Errorf("CertEnumCertificatesInStore: %w", err)
		}
		ctx = next
		stop, err := fn(ctx)
		if err != nil || stop {
			freeContext(ctx)
			return err
		}
	}
}

// isEndOfStore recognizes the errors CertEnumCertificatesInStore reports
// when no certificate is left: CRYPT_E_NOT_FOUND per the documentation,
// ERROR_NO_MORE_FILES on some store providers, and EINVAL, which the x/sys
// wrapper substitutes when the last error is zero.
func isEndOfStore(err error) bool {
	return isErrno(err, cryptENotFound) || errors.Is(err, windows.ERROR_NO_MORE_FILES) || errors.Is(err, syscall.EINVAL)
}

func isErrno(err error, code uint32) bool {
	var errno windows.Errno
	return errors.As(err, &errno) && uint32(errno) == code
}

// setKeyProvInfo links the stored certificate to the CNG container so that
// CryptAcquireCertificatePrivateKey opens the TPM key for it.
func setKeyProvInfo(ctx *windows.CertContext, keyName string) error {
	info := cryptKeyProvInfo{
		containerName:  wide(keyName),
		provName:       wide(ProviderPlatform),
		provType:       0, // CNG key storage provider
		flags:          0, // user key set, prompts allowed (the TPM key has no PIN)
		provParamCount: 0,
		provParam:      nil,
		keySpec:        0, // dwLegacyKeySpec for NCryptOpenKey
	}
	r, _, e := procCertSetCertificateContextProperty.Call(
		uintptr(unsafe.Pointer(ctx)),
		certKeyProvInfoPropID,
		0, // dwFlags
		uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		return fmt.Errorf("CertSetCertificateContextProperty(CERT_KEY_PROV_INFO): %w", e)
	}
	return nil
}

// wordAlign is the alignment the CRYPT_KEY_PROV_INFO view needs.
const wordAlign = 8

// readKeyProvInfo reads the certificate's CERT_KEY_PROV_INFO link: container
// and provider names, and whether the property exists at all; crypt32 packs
// the strings after the struct in the same buffer.
func readKeyProvInfo(ctx *windows.CertContext) (string, string, bool, error) {
	var size uint32
	r, _, e := procCertGetCertificateContextProperty.Call(
		uintptr(unsafe.Pointer(ctx)),
		certKeyProvInfoPropID,
		0,
		uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		if isErrno(e, cryptENotFound) {
			return "", "", false, nil
		}
		return "", "", false, fmt.Errorf("CertGetCertificateContextProperty(CERT_KEY_PROV_INFO, size): %w", e)
	}
	if uintptr(size) < unsafe.Sizeof(cryptKeyProvInfo{}) {
		return "", "", false, fmt.Errorf("CERT_KEY_PROV_INFO property is %d bytes, want at least %d",
			size, unsafe.Sizeof(cryptKeyProvInfo{}))
	}
	// A []uint64 backing keeps the struct view naturally aligned.
	words := make([]uint64, (size+wordAlign-1)/wordAlign)
	r, _, e = procCertGetCertificateContextProperty.Call(
		uintptr(unsafe.Pointer(ctx)),
		certKeyProvInfoPropID,
		uintptr(unsafe.Pointer(&words[0])),
		uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return "", "", false, fmt.Errorf("CertGetCertificateContextProperty(CERT_KEY_PROV_INFO): %w", e)
	}
	info := (*cryptKeyProvInfo)(unsafe.Pointer(&words[0]))
	container := windows.UTF16PtrToString(info.containerName)
	provider := windows.UTF16PtrToString(info.provName)
	runtime.KeepAlive(words)
	return container, provider, true, nil
}
