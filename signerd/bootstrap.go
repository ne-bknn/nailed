package signerd

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
)

// BootstrapOptions is an immutable one-host installation plan. OfflineDirectory
// must be outside Directory; only its public certificates/CRLs are copied online.
type BootstrapOptions struct {
	Directory        string   `json:"directory"`
	OfflineDirectory string   `json:"offline_directory"`
	Installation     string   `json:"installation"`
	SignerHosts      []string `json:"signer_hosts"`
	Gateways         []string `json:"gateways"`
}

// Bootstrap performs explicitly authorized, host-local initialization. The caller
// supplies the signer-owned Store; no network bootstrap endpoint exists.
func Bootstrap(ctx context.Context, store *Store, o BootstrapOptions) error {
	var err error
	o.Directory, err = filepath.Abs(o.Directory)
	if err != nil {
		return err
	}
	o.OfflineDirectory, err = filepath.Abs(o.OfflineDirectory)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(o.Directory, o.OfflineDirectory)
	if err != nil || rel == "." || !outside(rel) {
		return errors.New("offline roots must be outside the online directory")
	}
	rel, err = filepath.Rel(o.OfflineDirectory, o.Directory)
	if err != nil || rel == "." || !outside(rel) {
		return errors.New("online directory must be outside offline roots")
	}
	if _, err = (mtls.Identity{Installation: o.Installation, Service: "signer", Instance: "primary"}).URI(); err != nil {
		return err
	}
	if len(o.SignerHosts) == 0 || len(o.Gateways) == 0 {
		return errors.New("signer hosts and gateways are required")
	}
	for _, g := range o.Gateways {
		if _, err = (mtls.Identity{Installation: o.Installation, Service: "admission", Instance: "primary", Gateway: g}).URI(); err != nil {
			return err
		}
	}
	slices.Sort(o.SignerHosts)
	slices.Sort(o.Gateways)
	o.SignerHosts = slices.Compact(o.SignerHosts)
	o.Gateways = slices.Compact(o.Gateways)
	if err = privateDirectory(o.Directory); err != nil {
		return err
	}
	unlock, err := directoryLock(o.Directory)
	if err != nil {
		return err
	}
	defer unlock()
	intent, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		return err
	}
	if err = immutableFile(filepath.Join(o.Directory, "bootstrap.json"), intent); err != nil {
		return err
	}
	// Completed installations can be verified/retried without mounting offline keys.
	if _, err = os.Stat(filepath.Join(o.Directory, "bootstrap.complete")); err == nil {
		e, err := LoadEngine(ctx, store, o.Directory, Limits{})
		if err != nil {
			return err
		}
		return bootstrapLeaves(ctx, e, o)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = privateDirectory(o.OfflineDirectory); err != nil {
		return err
	}
	for _, domain := range []string{"vpn", "management"} {
		// Completed/imported issuer material requires no offline root access.
		online := filepath.Join(o.Directory, domain)
		complete := true
		for _, name := range []string{"key.pem", "issuer.pem", "root.pem", "root.crl"} {
			if _, statErr := os.Stat(filepath.Join(online, name)); statErr != nil {
				if !errors.Is(statErr, os.ErrNotExist) {
					return statErr
				}
				complete = false
			}
		}
		if complete {
			continue
		}
		rootDir := filepath.Join(o.OfflineDirectory, domain)
		if err = privateDirectory(rootDir); err != nil {
			return err
		}
		root, key, err := ensureCA(rootDir, o.Installation+"-"+domain+"-root", nil, nil, true)
		if err != nil {
			return err
		}
		if err = privateDirectory(online); err != nil {
			return err
		}
		if _, _, err = ensureCA(online, o.Installation+"-"+domain+"-issuer", root, key, false); err != nil {
			return err
		}
		if err = immutableFile(filepath.Join(online, "root.pem"), []byte(pki.PEMCertificate(root.Raw))); err != nil {
			return err
		}
		crlPath := filepath.Join(rootDir, "root.crl")
		der, err := os.ReadFile(crlPath)
		if errors.Is(err, os.ErrNotExist) {
			now := time.Now().UTC().Truncate(time.Second)
			der, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(365 * 24 * time.Hour)}, root, key)
			if err == nil {
				err = mtls.WriteFile(crlPath, der, 0o600)
			}
		}
		if err != nil {
			return err
		}
		var lists mtls.CRLs
		if err = lists.Accept(root, der, time.Now()); err != nil {
			return err
		}
		if err = immutableFile(filepath.Join(online, "root.crl"), der); err != nil {
			return err
		}
	}
	e, err := LoadEngine(ctx, store, o.Directory, Limits{})
	if err != nil {
		return err
	}
	if err = bootstrapLeaves(ctx, e, o); err != nil {
		return err
	}
	return immutableFile(filepath.Join(o.Directory, "bootstrap.complete"), []byte("version=1\n"))
}

func outside(rel string) bool {
	return rel == ".." || len(rel) > 3 && rel[:3] == ".."+string(filepath.Separator)
}
func privateDirectory(path string) error {
	if err := durableDirectories(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("PKI directory must be owner-only and not a symlink")
	}
	return nil
}
func directoryLock(dir string) (func(), error) {
	fd, err := syscall.Open(filepath.Join(dir, ".provision.lock"), syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = syscall.Close(fd)
		return nil, errors.New("another provisioning operation is running")
	}
	return func() { _ = syscall.Flock(fd, syscall.LOCK_UN); _ = syscall.Close(fd) }, nil
}
func immutableFile(path string, data []byte) error {
	old, err := os.ReadFile(path)
	if err == nil {
		if !bytes.Equal(old, data) {
			return fmt.Errorf("%w: existing %s differs", ErrConflict, filepath.Base(path))
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = mtls.CreateFile(path, data, 0o600); errors.Is(err, os.ErrExist) {
		old, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if bytes.Equal(old, data) {
			return nil
		}
		return ErrConflict
	}
	return err
}
func ensureKey(path string) (crypto.Signer, error) {
	key, err := pki.ReadKey(path)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err = pki.NewKey()
	if err != nil {
		return nil, err
	}
	raw, err := pki.KeyPEM(key)
	if err != nil {
		return nil, err
	}
	if err = mtls.CreateFile(path, raw, 0o600); err != nil {
		if errors.Is(err, os.ErrExist) {
			return pki.ReadKey(path)
		}
		return nil, err
	}
	return key, nil
}
func ensureCA(dir, name string, parent *x509.Certificate, parentKey crypto.Signer, root bool) (*x509.Certificate, crypto.Signer, error) {
	key, err := ensureKey(filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, nil, err
	}
	path := filepath.Join(dir, "issuer.pem")
	if root {
		path = filepath.Join(dir, "root.pem")
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		cert, err := pki.Certificate(raw)
		if err != nil {
			return nil, nil, err
		}
		pub, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			return nil, nil, err
		}
		if !bytes.Equal(pub, cert.RawSubjectPublicKeyInfo) || cert.Subject.CommonName != name || !cert.IsCA {
			return nil, nil, ErrConflict
		}
		issuer := parent
		if root {
			issuer = cert
		}
		if err = cert.CheckSignatureFrom(issuer); err != nil {
			return nil, nil, err
		}
		return cert, key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	serial, err := pki.RandomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(3 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	if root {
		tpl.NotAfter = now.Add(10 * 365 * 24 * time.Hour)
		tpl.MaxPathLen = 1
		tpl.MaxPathLenZero = false
		parent = tpl
		parentKey = key
	} else if tpl.NotAfter.After(parent.NotAfter) {
		tpl.NotAfter = parent.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, key.Public(), parentKey)
	if err != nil {
		return nil, nil, err
	}
	if err = immutableFile(path, []byte(pki.PEMCertificate(der))); err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

func bootstrapLeaves(ctx context.Context, e *Engine, o BootstrapOptions) error {
	for _, domain := range []string{"vpn", "management"} {
		der, err := e.RefreshCRL(ctx, domain, false)
		if err != nil {
			return err
		}
		if err = mtls.WriteFile(filepath.Join(o.Directory, domain, "issuer.crl"), der, 0o600); err != nil {
			return err
		}
	}
	services := []mtls.Identity{{Installation: o.Installation, Service: "signer", Instance: "primary"}, {Installation: o.Installation, Service: "control", Instance: "primary"}, {Installation: o.Installation, Service: "ra", Instance: "primary"}, {Installation: o.Installation, Service: "openvpn", Instance: "primary"}}
	for _, g := range o.Gateways {
		for _, s := range []string{"admission", "firewall"} {
			services = append(services, mtls.Identity{Installation: o.Installation, Service: s, Instance: "primary", Gateway: g})
		}
	}
	for _, i := range services {
		uri, _ := i.URI()
		name := i.Service
		if i.Gateway != "" {
			name += "-" + i.Gateway
		}
		r := Request{RequestID: "bootstrap-" + name, Profile: ManagementService, Identity: uri}
		if i.Service == "signer" || i.Service == "control" || i.Service == "ra" {
			for _, h := range o.SignerHosts {
				if ip := net.ParseIP(h); ip != nil {
					r.IPAddresses = append(r.IPAddresses, ip.String())
				} else {
					r.DNSNames = append(r.DNSNames, h)
				}
			}
		}
		if _, err := e.provision(ctx, filepath.Join(o.Directory, "services", name), r); err != nil {
			return err
		}
	}
	_, err := e.provision(ctx, filepath.Join(o.Directory, "services", "vpn-server"), Request{RequestID: "bootstrap-vpn-server", Profile: VPNServer, CommonName: "vpn-server"})
	return err
}

func (e *Engine) provision(ctx context.Context, dir string, r Request) (Result, error) {
	if err := privateDirectory(dir); err != nil {
		return Result{}, err
	}
	key, err := ensureKey(filepath.Join(dir, "key.pem"))
	if err != nil {
		return Result{}, err
	}
	// Persist the CSR because signatures in a recreated CSR need not be identical.
	path := filepath.Join(dir, "request.der")
	csr, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		csr, err = pki.NewCSR(key)
		if err == nil {
			err = immutableFile(path, csr)
		}
	}
	if err != nil {
		return Result{}, err
	}
	parsed, err := pki.CSR(csr)
	if err != nil {
		return Result{}, err
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return Result{}, err
	}
	if !bytes.Equal(pub, parsed.RawSubjectPublicKeyInfo) {
		return Result{}, ErrConflict
	}
	r.CSR = csr
	result, err := e.Sign(ctx, "host-local", r)
	if err != nil {
		return Result{}, err
	}
	if err = immutableFile(filepath.Join(dir, "certificate.pem"), []byte(result.CertificatePEM+result.IssuerPEM)); err != nil {
		return Result{}, err
	}
	return result, nil
}

// Provision creates a host-local service or server credential. Remote operator
// authorization is intentionally deferred until unified human authentication.
func (e *Engine) Provision(ctx context.Context, dir string, r Request) (Result, error) {
	if r.Profile != ManagementService && r.Profile != VPNServer {
		return Result{}, ErrForbidden
	}
	if err := privateDirectory(dir); err != nil {
		return Result{}, err
	}
	unlock, err := directoryLock(dir)
	if err != nil {
		return Result{}, err
	}
	defer unlock()
	if len(r.CSR) > 0 {
		result, err := e.Sign(ctx, "host-local", r)
		if err != nil {
			return Result{}, err
		}
		if err = immutableFile(filepath.Join(dir, "certificate.pem"), []byte(result.CertificatePEM+result.IssuerPEM)); err != nil {
			return Result{}, err
		}
		return result, nil
	}
	return e.provision(ctx, dir, r)
}

func durableDirectories(path string) error {
	if info, err := os.Lstat(path); err == nil {
		if !info.IsDir() {
			return errors.New("PKI parent is not a directory")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(path)
	if parent == path {
		return ErrInvalid
	}
	if err := durableDirectories(parent); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	d, err := os.Open(parent)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
