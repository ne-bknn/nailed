package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ne-bknn/nailed/enroll"
	"github.com/ne-bknn/nailed/linux/identity"
)

const (
	// EnrollDefaultTimeout bounds the whole enrollment flow, including the
	// interactive browser login.
	enrollDefaultTimeout = 5 * time.Minute
	// EnrollHTTPTimeout bounds each individual RA/ACME HTTP request.
	enrollHTTPTimeout = 30 * time.Second
)

// platformLinux is the registration platform value (docs/ATTESTATION.md §3).
const platformLinux = "linux"

// Manager is an enroll.Attester (docs/ATTESTATION.md §7).
var _ enroll.Attester = (*identity.Manager)(nil)

// cmdEnroll runs the self-service flow (ra/PLAN.md §8, docs/ATTESTATION.md
// §3 and §5): make sure an AK exists, register the device with the RA once
// (EK certificate → credential activation), then obtain a certificate on the
// persisted ACME account — or, on the first run and whenever the RA rejects
// the account, via SSO → EAB → newAccount. The challenge is answered with a
// real TPM2_Certify attestation; the CSR is signed by the TPM key; the issued
// chain lands in the store, where the PKCS#11 module picks it up.
func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	ra := fs.String("ra", "", "RA base URL (required), e.g. https://ra.corp.example")
	tier := fs.String("tier", "tier1", "assurance tier to enroll for")
	pinFlag := fs.String("pin", "", "PIN for a PIN-protected key (insecure; prefer prompt)")
	chainOut := fs.String("chain-out", "", "also write the full PEM chain to FILE")
	timeout := fs.Duration("timeout", enrollDefaultTimeout, "overall enrollment timeout (includes the browser login)")
	_ = fs.Parse(args)
	if *ra == "" {
		return errors.New("enroll requires -ra <url>")
	}

	m, err := enrollPreflight(*pinFlag)
	if err != nil {
		return err
	}
	if err = m.EnsureAK(); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	s := &enrollSession{
		ctx:    ctx,
		client: &http.Client{Timeout: enrollHTTPTimeout},
		m:      m,
		ra:     strings.TrimSuffix(*ra, "/"),
		tier:   *tier,
	}

	if err = s.ensureRegistered(); err != nil {
		return err
	}
	res, err := s.obtainCertificate()
	if err != nil {
		return err
	}
	return installAndReport(m, res, *chainOut, "Enrolled")
}

// enrollPreflight opens the identity manager, requires that an identity
// already exists (enrollment issues a certificate for an existing TPM key, it
// does not create one), and logs in if the key is PIN-protected.
func enrollPreflight(pinFlag string) (*identity.Manager, error) {
	m, err := openManager()
	if err != nil {
		return nil, err
	}
	st, err := m.Status()
	if err != nil {
		return nil, err
	}
	if !st.HasIdentity {
		return nil, errors.New("no identity — run 'nailed generate-identity' first")
	}
	if err := loginIfNeeded(m, pinFlag); err != nil {
		return nil, err
	}
	return m, nil
}

// enrollSession is one enroll run against one RA. The key-bound grant is obtained
// lazily and at most once: registration and account creation share it, and a
// run that needs neither never opens the browser.
type enrollSession struct {
	ctx        context.Context //nolint:containedctx // one CLI invocation; the session is the call scope
	client     *http.Client
	m          *identity.Manager
	ra         string
	tier       string
	idToken    string
	accountKey crypto.Signer
}

// token obtains OIDC plus local-MFA approval for both local keys on first use.
func (s *enrollSession) token() (string, error) {
	if s.idToken != "" {
		return s.idToken, nil
	}

	if s.accountKey == nil {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return "", e
		}
		s.accountKey = key
	}
	csr, err := s.m.CSR("nailed")
	if err != nil {
		return "", err
	}
	tok, err := enroll.AuthorizeEnrollment(s.ctx, s.client, s.ra, csr, s.accountKey)
	if err != nil {
		return "", err
	}

	s.idToken = tok
	return tok, nil
}

// ensureRegistered registers the AK with the RA unless a registration for
// this RA is already stored (docs/ATTESTATION.md §3): EK certificate + AK
// public area → credential-activation challenge → TPM2_ActivateCredential →
// activate. The RA's hardware-module value must be the one derived locally
// from the AK, or the later order identifier would never match.
func (s *enrollSession) ensureRegistered() error {
	if d, err := s.m.Device(); err == nil && d.RAURL == s.ra {
		return nil
	}
	tok, err := s.token()
	if err != nil {
		return err
	}
	ekCert, _, kind, err := s.m.EKCertificate()
	if err != nil {
		return fmt.Errorf("ek certificate: %w", err)
	}
	akPub, err := s.m.AKPublicArea()
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Registering this TPM (%s EK) with %s ...\n", kind, s.ra)
	reg, err := enroll.RegisterTPM(s.ctx, s.client, s.ra, tok, enroll.RegisterRequest{
		Platform: platformLinux, EKCert: ekCert, AKPub: akPub,
	})
	if err != nil {
		return err
	}
	secret, err := s.m.ActivateCredential(kind, reg.CredentialBlob, reg.EncryptedSecret)
	if err != nil {
		return fmt.Errorf("credential activation: %w", err)
	}
	act, err := enroll.ActivateTPM(s.ctx, s.client, s.ra, tok, reg.RegistrationID, secret)
	if err != nil {
		return err
	}
	hm, err := s.m.HardwareModule()
	if err != nil {
		return err
	}
	if act.HardwareModule != hm.String() {
		return fmt.Errorf("RA registered hardware-module %q, this AK derives %q", act.HardwareModule, hm)
	}
	if err := s.m.SaveDevice(identity.Device{
		HardwareModule: act.HardwareModule,
		DeviceID:       act.DeviceID,
		RAURL:          s.ra,
		RegisteredAt:   time.Now().UTC(),
	}); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Device registered: %s\n", act.HardwareModule)
	return nil
}

// obtainCertificate runs the ACME order: on the persisted account when one
// matches this RA and tier, falling back to SSO + EAB + newAccount when
// there is none or the RA rejects it (the new account then overwrites the
// record).
func (s *enrollSession) obtainCertificate() (*enroll.Result, error) {
	acct, key, err := s.m.Account()
	if err == nil && accountMatches(acct, s.ra, s.tier) {
		fmt.Fprintf(os.Stderr, "Enrolling (%s) on the stored account ...\n", s.tier)
		res, orderErr := runOrder(s.ctx, s.m, acct.Directory, key, acct.URL, nil)
		if orderErr == nil {
			return res, nil
		}
		if !enroll.IsAccountRejected(orderErr) {
			return nil, orderErr
		}
		fmt.Fprintf(os.Stderr, "The RA no longer accepts the stored account (%v); creating a new one.\n", orderErr)
	}

	tok, err := s.token()
	if err != nil {
		return nil, err
	}
	eab, err := enroll.MintEAB(s.ctx, s.client, s.ra, tok, s.tier)
	if err != nil {
		return nil, err
	}
	// The ACME account key is a software key: it authenticates the protocol,
	// not the device. It is persisted so renewals need no SSO.
	key = s.accountKey
	fmt.Fprintf(os.Stderr, "Enrolling (%s) on a new account ...\n", s.tier)
	res, err := runOrder(s.ctx, s.m, eab.Directory, key, "", &eab)
	if err != nil {
		return nil, err
	}
	if err := s.m.SaveAccount(identity.Account{
		URL:       res.AccountURL,
		Directory: eab.Directory,
		Tier:      s.tier,
		CreatedAt: time.Now().UTC(),
	}, key); err != nil {
		return nil, fmt.Errorf("persist acme account: %w", err)
	}
	return res, nil
}

// accountMatches reports whether a stored account belongs to this RA and
// tier (its directory lives under the RA URL).
func accountMatches(a identity.Account, ra, tier string) bool {
	return a.URL != "" && a.Tier == tier && strings.HasPrefix(a.Directory, ra+"/")
}

// runOrder runs one ACME order with the TPM as attester and CSR signer.
func runOrder(
	ctx context.Context, m *identity.Manager, directory string, key crypto.Signer, accountURL string,
	eab *enroll.EAB,
) (*enroll.Result, error) {
	hm, err := m.HardwareModule()
	if err != nil {
		return nil, err
	}
	cn, err := os.Hostname()
	if err != nil || cn == "" {
		cn = "nailed"
	}
	return enroll.Enroll(ctx, enroll.Input{
		HTTPClient: &http.Client{Timeout: enrollHTTPTimeout},
		Progress: func(stage string) {
			fmt.Fprintf(os.Stderr, "  %s ...\n", stage)
		},
		Directory:      directory,
		EAB:            eab,
		AccountKey:     key,
		AccountURL:     accountURL,
		HardwareModule: hm,
		Attester:       m,
		// The RA derives the real subject from the SSO identity; this CN is
		// advisory only.
		NewCSR: func() ([]byte, error) { return m.CSR(cn) },
	})
}

// installAndReport imports the issued chain into the store (where the
// PKCS#11 module picks it up immediately), optionally writes the chain to
// chainOut, and prints a summary.
func installAndReport(m *identity.Manager, res *enroll.Result, chainOut, verb string) error {
	if err := m.ImportChain(res.DER); err != nil {
		return err
	}
	if chainOut != "" {
		// The chain file is a public certificate chain, not a secret; 0o644 is
		// intended so other tools/services can read it without extra setup.
		//nolint:gosec // G306: public cert chain, world-readable by design
		if err := os.WriteFile(chainOut, res.ChainPEM(), 0o644); err != nil {
			return err
		}
	}

	leaf, err := x509.ParseCertificate(res.DER[0])
	if err != nil {
		return fmt.Errorf("issued certificate does not parse: %w", err)
	}
	fmt.Printf("%s: %s (expires %s)\n", verb, leaf.Subject.CommonName, leaf.NotAfter.Format(time.RFC3339))
	fmt.Println("The certificate is in the store; PKCS#11 consumers pick it up immediately.")
	return nil
}
