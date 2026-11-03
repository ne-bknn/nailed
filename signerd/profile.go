package signerd

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"gitcode.cdek.tech/security/network/openvpn/svcservice/mtls"
	"gitcode.cdek.tech/security/network/openvpn/svcservice/pki"
)

var (
	identifier  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	fingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)
	dnsLabel    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Limits bounds leaf lifetimes. Zero values select conservative defaults.
type Limits struct {
	Service   time.Duration
	VPNClient time.Duration
	VPNServer time.Duration
	CRL       time.Duration
}

func (l Limits) defaults() Limits {
	if l.Service == 0 {
		l.Service = 7 * 24 * time.Hour
	}
	if l.VPNClient == 0 {
		l.VPNClient = 24 * time.Hour
	}
	if l.VPNServer == 0 {
		l.VPNServer = 30 * 24 * time.Hour
	}
	if l.CRL == 0 {
		l.CRL = 24 * time.Hour
	}
	return l
}

func (e *Engine) normalize(r Request) (Request, string, error) {
	if !identifier.MatchString(r.RequestID) || len(r.CSR) > 16<<10 {
		return r, "", ErrInvalid
	}
	if _, err := pki.CSR(r.CSR); err != nil {
		return r, "", fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	lifetimeLimit := e.limits.Service
	issuer := "management"
	switch r.Profile {
	case ManagementService:
		i, err := mtls.ParseIdentity(r.Identity)
		if err != nil || i.Installation != e.installation || r.CommonName != "" {
			return r, "", ErrInvalid
		}
	case ManagementHuman:
		i, err := mtls.ParseHumanIdentity(r.Identity)
		if err != nil || i.Installation != e.installation || r.CommonName != "" ||
			len(r.DNSNames)+len(r.IPAddresses) > 0 || r.RenewalFrom != "" {
			return r, "", ErrInvalid
		}
		lifetimeLimit = 8 * time.Hour
	case VPNClient:
		issuer = "vpn"
		lifetimeLimit = e.limits.VPNClient
		if !identifier.MatchString(r.CommonName) || r.Identity != "" || len(r.DNSNames) > 0 || len(r.IPAddresses) > 0 || r.RenewalFrom != "" {
			return r, "", ErrInvalid
		}
	case VPNServer:
		issuer = "vpn"
		lifetimeLimit = e.limits.VPNServer
		if !identifier.MatchString(r.CommonName) || r.Identity != "" || r.RenewalFrom != "" {
			return r, "", ErrInvalid
		}
	default:
		return r, "", ErrInvalid
	}
	if r.LifetimeSeconds == 0 {
		r.LifetimeSeconds = int64(lifetimeLimit / time.Second)
	}
	if r.LifetimeSeconds < 60 || r.LifetimeSeconds > int64(lifetimeLimit/time.Second) {
		return r, "", ErrInvalid
	}
	if len(r.DNSNames)+len(r.IPAddresses) > 16 {
		return r, "", ErrInvalid
	}
	r.DNSNames = slices.Clone(r.DNSNames)
	r.IPAddresses = slices.Clone(r.IPAddresses)
	for _, name := range r.DNSNames {
		if len(name) > 253 || net.ParseIP(name) != nil {
			return r, "", ErrInvalid
		}
		for _, label := range strings.Split(name, ".") {
			if !dnsLabel.MatchString(label) {
				return r, "", ErrInvalid
			}
		}
	}
	for _, s := range r.IPAddresses {
		ip := net.ParseIP(s)
		if ip == nil || ip.String() != s {
			return r, "", ErrInvalid
		}
	}
	slices.Sort(r.DNSNames)
	slices.Sort(r.IPAddresses)
	r.DNSNames = slices.Compact(r.DNSNames)
	r.IPAddresses = slices.Compact(r.IPAddresses)
	if r.RenewalFrom != "" && !fingerprint.MatchString(r.RenewalFrom) {
		return r, "", ErrInvalid
	}
	return r, issuer, nil
}

func template(r Request, serial *big.Int, before, after time.Time) (*x509.Certificate, error) {
	t := &x509.Certificate{SerialNumber: serial, NotBefore: before, NotAfter: after, Subject: pkix.Name{CommonName: r.CommonName}, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, DNSNames: r.DNSNames}
	for _, ip := range r.IPAddresses {
		t.IPAddresses = append(t.IPAddresses, net.ParseIP(ip))
	}
	switch r.Profile {
	case ManagementService, ManagementHuman:
		u, err := url.Parse(r.Identity)
		if err != nil {
			return nil, err
		}
		t.URIs = []*url.URL{u}
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		if len(t.DNSNames)+len(t.IPAddresses) > 0 {
			t.ExtKeyUsage = append(t.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
		}
	case VPNClient:
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	case VPNServer:
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	default:
		return nil, ErrInvalid
	}
	return t, nil
}
