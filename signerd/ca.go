package signerd

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
)

// SignIntermediate signs a CSR under an explicitly selected offline root. The
// result is a path-length-zero issuing CA; arbitrary CSR extensions are rejected.
func SignIntermediate(rootDir, csrPath, name, out string) error {
	if !identifier.MatchString(name) {
		return ErrInvalid
	}
	raw, err := os.ReadFile(filepath.Join(rootDir, "root.pem"))
	if err != nil {
		return err
	}
	root, err := pki.Certificate(raw)
	if err != nil {
		return err
	}
	key, err := pki.ReadKey(filepath.Join(rootDir, "key.pem"))
	if err != nil {
		return err
	}
	csrRaw, err := os.ReadFile(csrPath)
	if err != nil {
		return err
	}
	csr, err := pki.CSR(csrRaw)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	if !root.IsCA || root.MaxPathLenZero || now.Before(root.NotBefore) || !now.Before(root.NotAfter) {
		return ErrForbidden
	}
	// This workflow is explicitly offline and refuses replacing an existing CA.
	if _, err = os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
		return ErrConflict
	}
	serial, err := pki.RandomSerial()
	if err != nil {
		return err
	}
	after := now.Add(3 * 365 * 24 * time.Hour)
	if after.After(root.NotAfter) {
		after = root.NotAfter
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: now, NotAfter: after, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, root, csr.PublicKey, key)
	if err != nil {
		return err
	}
	return immutableFile(out, []byte(pki.PEMCertificate(der)))
}

// ImportDomain stages an already signed issuer and public root material before
// bootstrap. It never replaces an existing binding or copies the root key online.
func ImportDomain(dir, domain, rootPath, issuerPath, keyPath, crlPath string) error {
	if domain != "vpn" && domain != "management" {
		return ErrInvalid
	}
	if err := privateDirectory(dir); err != nil {
		return err
	}
	unlock, err := directoryLock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	rootRaw, err := os.ReadFile(rootPath)
	if err != nil {
		return err
	}
	root, err := pki.Certificate(rootRaw)
	if err != nil {
		return err
	}
	issuerRaw, err := os.ReadFile(issuerPath)
	if err != nil {
		return err
	}
	issuer, err := pki.Certificate(issuerRaw)
	if err != nil {
		return err
	}
	key, err := pki.ReadKey(keyPath)
	if err != nil {
		return err
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return err
	}
	if bytes.Equal(root.Raw, issuer.Raw) || !issuer.IsCA || !issuer.MaxPathLenZero || !bytes.Equal(pub, issuer.RawSubjectPublicKeyInfo) {
		return ErrInvalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err = issuer.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return err
	}
	crl, err := os.ReadFile(crlPath)
	if err != nil {
		return err
	}
	lists := &mtls.CRLs{}
	if err = lists.Accept(root, crl, time.Now()); err != nil {
		return err
	}
	if err = lists.Check([]*x509.Certificate{issuer, root}, time.Now()); err != nil {
		return err
	}
	keyRaw, err := pki.KeyPEM(key)
	if err != nil {
		return err
	}
	target := filepath.Join(dir, domain)
	if err = privateDirectory(target); err != nil {
		return err
	}
	for _, entry := range []struct {
		name string
		data []byte
	}{{"key.pem", keyRaw}, {"issuer.pem", issuerRaw}, {"root.pem", rootRaw}, {"root.crl", crl}} {
		if err = immutableFile(filepath.Join(target, entry.name), entry.data); err != nil {
			return err
		}
	}
	return nil
}

// RootCRL refreshes an offline root's complete list, optionally adding a permanent
// issuer revocation. Existing revocations are retained; numbers never go backwards.
func RootCRL(rootDir, out, serial string, reason int) error {
	if !validReason(reason) {
		return ErrInvalid
	}
	unlock, err := directoryLock(rootDir)
	if err != nil {
		return err
	}
	defer unlock()
	raw, err := os.ReadFile(filepath.Join(rootDir, "root.pem"))
	if err != nil {
		return err
	}
	root, err := pki.Certificate(raw)
	if err != nil {
		return err
	}
	key, err := pki.ReadKey(filepath.Join(rootDir, "key.pem"))
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	if now.Before(root.NotBefore) || !now.Before(root.NotAfter) {
		return ErrForbidden
	}
	var entries []x509.RevocationListEntry
	number := big.NewInt(1)
	old, err := os.ReadFile(filepath.Join(rootDir, "root.crl"))
	if err == nil {
		list, err := x509.ParseRevocationList(old)
		if err != nil {
			return err
		}
		if err = list.CheckSignatureFrom(root); err != nil {
			return err
		}
		if list.Number == nil {
			return ErrInvalid
		}
		number.Add(list.Number, big.NewInt(1))
		entries = list.RevokedCertificateEntries
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if serial != "" {
		n, ok := new(big.Int).SetString(serial, 10)
		if !ok || n.Sign() <= 0 || n.BitLen() > 159 {
			return ErrInvalid
		}
		found := false
		for _, entry := range entries {
			if entry.SerialNumber.Cmp(n) == 0 {
				if entry.ReasonCode != reason {
					return ErrConflict
				}
				found = true
			}
		}
		if !found {
			entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: now, ReasonCode: reason})
		}
	}
	after := now.Add(365 * 24 * time.Hour)
	if after.After(root.NotAfter) {
		after = root.NotAfter
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: number, ThisUpdate: now, NextUpdate: after, RevokedCertificateEntries: entries}, root, key)
	if err != nil {
		return err
	}
	path := filepath.Join(rootDir, "root.crl")
	if err = mtls.WriteFile(path, der, 0o600); err != nil {
		return err
	}
	if out != "" && out != path {
		lists := &mtls.CRLs{}
		if err = lists.Load(root, out, now); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return lists.Install(root, der, out, now)
	}
	return nil
}
