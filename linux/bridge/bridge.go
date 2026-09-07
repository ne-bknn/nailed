// Command bridge compiles to a C archive (-buildmode=c-archive) that exposes the
// identity facade to the C PKCS#11 module in-process. There is no socket and no
// daemon: the module links this archive and drives the TPM directly. A single
// lazily-opened Manager lives for the host process's lifetime, so a PIN supplied
// via nailed_tpm_login stays cached for subsequent signs.
//
// Buffer convention: data-returning functions write into a caller-supplied
// buffer and return the byte count, or a negative result code on error. Result
// codes mirror nailed_result_t in nailed_client.h so the C backend can pass them
// through.
package main

import "C"

import (
	"errors"
	"sync"
	"unsafe"

	"github.com/ne-bknn/nailed/linux/identity"
)

// Result codes, aligned with nailed_result_t.
const (
	rcOK               = 0
	rcNoCertificate    = -5
	rcSigningFailed    = -6
	rcBufferTooSmall   = -7
	rcNoIdentity       = -8
	rcPINIncorrect     = -9
	keyTypeNoAuth      = 1 // → user-presence (no PIN)
	keyTypeAppPassword = 2 // → application-password (PIN)
)

var (
	mgr        *identity.Manager
	errOpenMgr error
	mgrOnce    sync.Once
)

// manager lazily opens the identity Manager against the real TPM and the store
// at $NAILED_HOME (or the default location).
func manager() (*identity.Manager, error) {
	mgrOnce.Do(func() { mgr, errOpenMgr = identity.Open("") })
	return mgr, errOpenMgr
}

// copyOut writes data into out[:outMax] and returns its length, or
// rcBufferTooSmall if it does not fit.
func copyOut(data []byte, out *C.uchar, outMax C.int) C.int {
	if C.int(len(data)) > outMax {
		return rcBufferTooSmall
	}
	if len(data) > 0 {
		dst := unsafe.Slice((*byte)(unsafe.Pointer(out)), int(outMax))
		copy(dst, data)
	}
	return C.int(len(data))
}

//export nailed_tpm_available
func nailed_tpm_available() C.int {
	m, err := manager()
	if err != nil {
		return 0
	}
	st, err := m.Status()
	if err != nil || !st.HasIdentity {
		return 0
	}
	return 1
}

//export nailed_tpm_key_type
func nailed_tpm_key_type() C.int {
	m, err := manager()
	if err != nil {
		return rcNoIdentity
	}
	kt, err := m.KeyType()
	if err != nil {
		return rcNoIdentity
	}
	if kt == identity.PIN {
		return keyTypeAppPassword
	}
	return keyTypeNoAuth
}

//export nailed_tpm_login
func nailed_tpm_login(pin *C.uchar, pinLen C.int) C.int {
	m, err := manager()
	if err != nil {
		return rcNoIdentity
	}
	p := C.GoBytes(unsafe.Pointer(pin), pinLen)
	err = m.Login(p)
	if err != nil {
		return rcPINIncorrect
	}
	return rcOK
}

//export nailed_tpm_sign
func nailed_tpm_sign(digest *C.uchar, digLen C.int, out *C.uchar, outMax C.int) C.int {
	m, err := manager()
	if err != nil {
		return rcNoIdentity
	}
	d := C.GoBytes(unsafe.Pointer(digest), digLen)
	sig, err := m.Sign(d)
	if err != nil {
		if errors.Is(err, identity.ErrLoginRequired) {
			return rcPINIncorrect
		}
		if errors.Is(err, identity.ErrNoIdentity) {
			return rcNoIdentity
		}
		return rcSigningFailed
	}
	return copyOut(sig, out, outMax)
}

//export nailed_tpm_certificate
func nailed_tpm_certificate(out *C.uchar, outMax C.int) C.int {
	m, err := manager()
	if err != nil {
		return rcNoIdentity
	}
	der, err := m.Certificate()
	if err != nil {
		if errors.Is(err, identity.ErrNoIdentity) {
			return rcNoIdentity
		}
		return rcNoCertificate
	}
	return copyOut(der, out, outMax)
}

//export nailed_tpm_pubkey
func nailed_tpm_pubkey(out *C.uchar, outMax C.int) C.int {
	m, err := manager()
	if err != nil {
		return rcNoIdentity
	}
	pub, err := m.PublicKey()
	if err != nil {
		return rcNoIdentity
	}
	point, err := pub.Bytes()
	if err != nil {
		return rcNoIdentity
	}
	return copyOut(point, out, outMax)
}

func main() {}
