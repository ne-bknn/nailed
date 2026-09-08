//go:build windows

// pcpprobe is a standalone probe of the Microsoft Platform Crypto Provider,
// independent of internal/cngstore: it queries provider and key properties
// (Impl Type, PCP_PLATFORM_TYPE, the EK certificate properties, ...) and the
// NCryptCreateClaim variants, printing status codes, sizes and leading
// bytes. Run it on the test VM with `vm.sh probe` when a cngstore call
// misbehaves, to see what the provider actually returns. Its own module so
// the windows module's build/lint/test do not include it.
package main

import (
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	ncrypt      = syscall.NewLazyDLL("ncrypt.dll")
	pOpenProv   = ncrypt.NewProc("NCryptOpenStorageProvider")
	pOpenKey    = ncrypt.NewProc("NCryptOpenKey")
	pGetProp    = ncrypt.NewProc("NCryptGetProperty")
	pCreateClm  = ncrypt.NewProc("NCryptCreateClaim")
	pFreeObject = ncrypt.NewProc("NCryptFreeObject")
)

type bcryptBuffer struct {
	cb  uint32
	typ uint32
	pv  unsafe.Pointer
}
type bcryptBufferDesc struct {
	version uint32
	count   uint32
	buffers *bcryptBuffer
}

func wide(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func getProp(h uintptr, name string) ([]byte, uintptr) {
	var size uint32
	r, _, _ := pGetProp.Call(h, uintptr(unsafe.Pointer(wide(name))), 0, 0, uintptr(unsafe.Pointer(&size)), 0)
	if r != 0 {
		return nil, r
	}
	if size == 0 {
		return []byte{}, 0
	}
	buf := make([]byte, size)
	r, _, _ = pGetProp.Call(h, uintptr(unsafe.Pointer(wide(name))), uintptr(unsafe.Pointer(&buf[0])), uintptr(size), uintptr(unsafe.Pointer(&size)), 0)
	if r != 0 {
		return nil, r
	}
	return buf[:size], 0
}

func report(what string, b []byte, rc uintptr) {
	if rc != 0 {
		fmt.Printf("  %-22s rc=%#x\n", what, rc)
		return
	}
	head := b
	if len(head) > 24 {
		head = head[:24]
	}
	extra := ""
	if len(b) == 4 {
		extra = fmt.Sprintf(" dword=%#x", binary.LittleEndian.Uint32(b))
	}
	if len(b) > 0 && b[0] == 0x30 {
		if c, err := x509.ParseCertificate(b); err == nil {
			extra = fmt.Sprintf(" X509 subject=%q issuer=%q", c.Subject.String(), c.Issuer.String())
		} else {
			extra = " DER? parse: " + err.Error()
		}
	}
	if len(b) > 0 && len(b)%2 == 0 && b[1] == 0 && b[0] >= 0x20 && b[0] < 0x7f {
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[2*i:])
		}
		extra += " str=" + fmt.Sprintf("%q", syscall.UTF16ToString(u))
	}
	fmt.Printf("  %-22s %4d bytes  %s%s\n", what, len(b), hex.EncodeToString(head), extra)
}

func claim(subject, authority uintptr, typ uint32, bufs []bcryptBuffer) (uint32, uintptr) {
	var desc *bcryptBufferDesc
	if len(bufs) > 0 {
		desc = &bcryptBufferDesc{version: 0, count: uint32(len(bufs)), buffers: &bufs[0]}
	}
	var size uint32
	r, _, _ := pCreateClm.Call(subject, authority, uintptr(typ), uintptr(unsafe.Pointer(desc)), 0, 0, uintptr(unsafe.Pointer(&size)), 0)
	return size, r
}

func main() {
	var prov uintptr
	if r, _, _ := pOpenProv.Call(uintptr(unsafe.Pointer(&prov)), uintptr(unsafe.Pointer(wide("Microsoft Platform Crypto Provider"))), 0); r != 0 {
		fmt.Printf("NCryptOpenStorageProvider: %#x\n", r)
		return
	}
	defer pFreeObject.Call(prov)

	fmt.Println("provider properties:")
	for _, n := range []string{"Impl Type", "Name", "PCP_PLATFORM_TYPE", "PCP_PROVIDER_VERSION", "PCP_EKCERT", "PCP_EKNVCERT", "PCP_RSA_EKNVCERT", "PCP_ECC_EKNVCERT", "PCP_EKPUB", "PCP_SRKPUB", "PCP_PLATFORMHANDLE", "PCP_PCRTABLE"} {
		b, rc := getProp(prov, n)
		report(n, b, rc)
	}

	fmt.Println("EK properties with a pre-sized 16 KiB buffer (no size call):")
	for _, n := range []string{"PCP_EKCERT", "PCP_EKNVCERT", "PCP_RSA_EKNVCERT", "PCP_ECC_EKNVCERT"} {
		buf := make([]byte, 16384)
		var got uint32
		r, _, _ := pGetProp.Call(prov, uintptr(unsafe.Pointer(wide(n))), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&got)), 0)
		if r != 0 {
			fmt.Printf("  %-22s rc=%#x pcbResult=%d\n", n, r, got)
			continue
		}
		report(n+"[16K]", buf[:got], 0)
	}

	for _, kn := range []string{"nailed-identity", "nailed-aik"} {
		var key uintptr
		if r, _, _ := pOpenKey.Call(prov, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(wide(kn))), 0, 0); r != 0 {
			fmt.Printf("key %s: NCryptOpenKey %#x\n", kn, r)
			continue
		}
		fmt.Printf("key %s properties:\n", kn)
		for _, n := range []string{"Impl Type", "Algorithm Name", "Key Type", "Export Policy", "Key Usage", "PCP_KEY_USAGE_POLICY", "PCP_TPM12_IDBINDING", "PCP_KEYATTESTATION", "PCP_EKCERT", "PCP_EKNVCERT"} {
			b, rc := getProp(key, n)
			report(n, b, rc)
		}
		if kn == "nailed-aik" {
			fmt.Println("platform claim variants (NCryptCreateClaim 0x10000, size call):")
			nonce := make([]byte, 32)
			for i := range nonce {
				nonce[i] = byte(i)
			}
			for _, mask := range []uint32{0x00FFFFFF, 0x0000FFFF, 0x000000FF, 0x00000080, 0x0} {
				m := mask
				bufs := []bcryptBuffer{{cb: 4, typ: 80, pv: unsafe.Pointer(&m)}, {cb: 32, typ: 81, pv: unsafe.Pointer(&nonce[0])}}
				sz, rc := claim(key, 0, 0x10000, bufs)
				fmt.Printf("  mask=%#08x + nonce32     size=%d rc=%#x\n", mask, sz, rc)
			}
			m := uint32(0x00FFFFFF)
			sz, rc := claim(key, 0, 0x10000, []bcryptBuffer{{cb: 4, typ: 80, pv: unsafe.Pointer(&m)}})
			fmt.Printf("  mask only                 size=%d rc=%#x\n", sz, rc)
			sz, rc = claim(key, 0, 0x10000, []bcryptBuffer{{cb: 32, typ: 81, pv: unsafe.Pointer(&nonce[0])}})
			fmt.Printf("  nonce only                size=%d rc=%#x\n", sz, rc)
			sz, rc = claim(key, 0, 0x10000, nil)
			fmt.Printf("  no params                 size=%d rc=%#x\n", sz, rc)
			sz, rc = claim(0, key, 0x10000, []bcryptBuffer{{cb: 4, typ: 80, pv: unsafe.Pointer(&m)}, {cb: 32, typ: 81, pv: unsafe.Pointer(&nonce[0])}})
			fmt.Printf("  subject=NULL authority=AIK size=%d rc=%#x\n", sz, rc)
			sz, rc = claim(key, key, 0x10000, []bcryptBuffer{{cb: 4, typ: 80, pv: unsafe.Pointer(&m)}, {cb: 32, typ: 81, pv: unsafe.Pointer(&nonce[0])}})
			fmt.Printf("  subject=AIK authority=AIK size=%d rc=%#x\n", sz, rc)
			// Fetch the working platform claim in full and dump its head.
			{
				m := uint32(0x0000FFFF)
				bufs := []bcryptBuffer{{cb: 4, typ: 80, pv: unsafe.Pointer(&m)}, {cb: 32, typ: 81, pv: unsafe.Pointer(&nonce[0])}}
				desc := &bcryptBufferDesc{version: 0, count: 2, buffers: &bufs[0]}
				var size uint32
				pCreateClm.Call(0, key, 0x10000, uintptr(unsafe.Pointer(desc)), 0, 0, uintptr(unsafe.Pointer(&size)), 0)
				out := make([]byte, size)
				r, _, _ := pCreateClm.Call(0, key, 0x10000, uintptr(unsafe.Pointer(desc)), uintptr(unsafe.Pointer(&out[0])), uintptr(size), uintptr(unsafe.Pointer(&size)), 0)
				fmt.Printf("platform claim (subject=NULL, authority=AIK, mask 0xFFFF, nonce32): rc=%#x %d bytes\n", r, size)
				if r == 0 {
					out = out[:size]
					fmt.Printf("  head: %s\n", hex.EncodeToString(out[:64]))
					fmt.Printf("  outer header dwords:")
					for i := 0; i < 7; i++ {
						fmt.Printf(" %#x", binary.LittleEndian.Uint32(out[4*i:]))
					}
					fmt.Println()
					if len(out) > 28+28 {
						fmt.Printf("  inner @28: magic %q dwords:", string(out[28:32]))
						for i := 1; i < 7; i++ {
							fmt.Printf(" %#x", binary.LittleEndian.Uint32(out[28+4*i:]))
						}
						fmt.Println()
					}
					_ = os.WriteFile(`C:\nailed\out\plat-probe.bin`, out, 0o600)
				}
			}
			fmt.Println("authority claim (0x1) size call:", func() string { s, r := claim(key, 0, 0x1, nil); return fmt.Sprintf("size=%d rc=%#x", s, r) }())
		}
		pFreeObject.Call(key)
	}
}
