//go:build windows

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/ne-bknn/nailed/enroll"
	"github.com/ne-bknn/nailed/windows/internal/cngstore"
	"github.com/ne-bknn/nailed/windows/internal/identity"
	"github.com/ne-bknn/nailed/windows/internal/records"
)

const (
	// Bound on the whole enrollment flow, including the interactive browser
	// login.
	enrollDefaultTimeout = 5 * time.Minute
	// Bound on each individual RA/ACME HTTP request.
	enrollHTTPTimeout = 30 * time.Second
	defaultTier       = "tier1"
	chainFilePerm     = 0o644
)

// issued is the outcome of one ACME run: the chain and, once the enroll API
// exposes it, the account URL to persist for SSO-less renewal.
type issued struct {
	res        *enroll.Result
	accountURL string
}

// cmdEnroll runs the self-service flow (ra/PLAN.md §8 tier 1): SSO login →
// EAB → ACME order → CSR signed by the TPM key → certificate into
// CurrentUser\My linked to the key, records persisted for the lifecycle.
func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	ra := fs.String("ra", "", "RA base URL (required), e.g. https://ra.corp.example")
	tier := fs.String("tier", defaultTier, "assurance tier to enroll for")
	chainOut := fs.String("chain-out", "", "also write the full PEM chain to FILE")
	timeout := fs.Duration("timeout", enrollDefaultTimeout, "overall enrollment timeout (includes the browser login)")
	_ = fs.Parse(args)
	if *ra == "" {
		return errors.New("enroll requires -ra <url>")
	}

	m, err := requireIdentity()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	return enrollFlow(ctx, m, *ra, *tier, *chainOut)
}

// enrollFlow is the full enrollment shared by enroll and renew: portal
// config → SSO → EAB → ACME → install → persist → report.
func enrollFlow(ctx context.Context, m *identity.Manager, raURL, tier, chainOut string) error {
	client := &http.Client{Timeout: enrollHTTPTimeout}
	eab, err := loginAndMintEAB(ctx, client, raURL, tier)
	if err != nil {
		return err
	}
	// The ACME account key is a software key: it authenticates the protocol,
	// not the device. A fresh key per run, persisted so that the persisted-
	// account API can reuse it. TODO(enroll-api): reuse the stored key and
	// account URL instead of minting a new account on every run.
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate account key: %w", err)
	}

	out, err := runEnrollment(ctx, m, tier, eab, accountKey)
	if err != nil {
		return err
	}
	if err := m.ImportCertificate(out.res.DER[0]); err != nil {
		return err
	}
	if err := persistRecords(m, raURL, tier, eab.Directory, accountKey, out); err != nil {
		return err
	}
	if chainOut != "" {
		// The chain is public; world-readable so other tools can use it.
		if err := os.WriteFile(chainOut, out.res.ChainPEM(), chainFilePerm); err != nil {
			return err
		}
	}
	return report(out.res.DER[0])
}

// loginAndMintEAB fetches the RA portal config, runs OIDC auth-code+PKCE in
// the browser and exchanges the ID token for a single-use EAB.
func loginAndMintEAB(ctx context.Context, client *http.Client, raURL, tier string) (enroll.EAB, error) {
	cfg, err := enroll.FetchPortalConfig(ctx, client, raURL)
	if err != nil {
		return enroll.EAB{}, err
	}
	fmt.Fprintf(os.Stderr, "Logging in via %s ...\n", cfg.Issuer)
	idToken, err := enroll.Login(ctx, enroll.LoginConfig{Issuer: cfg.Issuer, ClientID: cfg.ClientID})
	if err != nil {
		return enroll.EAB{}, err
	}
	return enroll.MintEAB(ctx, client, raURL, idToken, tier)
}

// runEnrollment is the single place that calls enroll.Enroll. It is written
// against the CURRENT enroll API — Input{Directory, EAB, AccountKey,
// HardwareModuleID, NewCSR} and Result{DER} — and is the one function to
// adapt when the docs/ATTESTATION.md §7 API lands:
//
// TODO(enroll-api):
//   - HardwareModuleID (interim "tpm-pub-sha256:…" value, identical to the
//     Linux agent) → Input.HardwareModule = attobj.TPMIdentifier(akPub), where
//     akPub is pcpclaim.ParseIdentityBinding(cngstore.AIKIdentityBinding(aik)).Public
//     of the AK registered per §3.
//   - Input.Attester: cngstore.ClaimSubject(key, aik, SHA-256(keyAuthorization))
//     → pcpclaim.ParseKeyAttestation → attobj.TPMStatement{CertInfo: KeyAttest
//     (size prefix stripped), Sig: Signature.DER(), PubArea: KeyBlob (stripped)}.
//   - Input.AccountURL from records.Account.URL (EAB then nil) and
//     Result.AccountURL back into issued.accountURL for SSO-less renewal.
func runEnrollment(
	ctx context.Context, m *identity.Manager, tier string, eab enroll.EAB, accountKey *ecdsa.PrivateKey,
) (issued, error) {
	hwID, err := hardwareModuleID(m)
	if err != nil {
		return issued{}, err
	}
	cn, err := os.Hostname()
	if err != nil || cn == "" {
		cn = "nailed"
	}

	fmt.Fprintf(os.Stderr, "Enrolling (%s) ...\n", tier)
	res, err := enroll.Enroll(ctx, enroll.Input{
		Directory:        eab.Directory,
		EAB:              eab,
		AccountKey:       accountKey,
		HardwareModuleID: hwID,
		// The RA derives the real subject from the SSO identity; this CN is
		// advisory only. The CSR requests the Client Authentication EKU.
		NewCSR: func() ([]byte, error) { return m.CSR(cn) },
	})
	if err != nil {
		return issued{}, err
	}
	return issued{res: res}, nil // accountURL: not exposed by the current Result
}

// hardwareModuleID derives the order's hardware-module identifier from the
// TPM-resident public key — the interim scheme the Linux agent uses until
// the registered AK provides the §2 serial. The RA never trusts this value
// on its own either way (ra/PLAN.md §2).
func hardwareModuleID(m *identity.Manager) (string, error) {
	pub, err := m.PublicKey()
	if err != nil {
		return "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(spki)
	return "tpm-pub-sha256:" + hex.EncodeToString(sum[:]), nil
}

// persistRecords writes the lifecycle records after a successful install:
// the account key and record (docs §5 "Account persistence"), the device
// record (§2 identifier; device_id stays empty until §3 registration), and
// the chain.
func persistRecords(
	m *identity.Manager, raURL, tier, directory string, accountKey *ecdsa.PrivateKey, out issued,
) error {
	rec := m.Records()
	now := time.Now().UTC()
	if err := rec.WriteAccountKey(accountKey); err != nil {
		return err
	}
	if err := rec.WriteAccount(records.Account{
		URL: out.accountURL, Directory: directory, Tier: tier, CreatedAt: now,
	}); err != nil {
		return err
	}
	hwID, err := hardwareModuleID(m)
	if err != nil {
		return err
	}
	dev := records.Device{HardwareModule: hwID, RAURL: raURL, RegisteredAt: now}
	if old, err := rec.ReadDevice(); err == nil && old.DeviceID != "" {
		dev.DeviceID, dev.RegisteredAt = old.DeviceID, old.RegisteredAt // keep a §3 registration
	}
	if err := rec.WriteDevice(dev); err != nil {
		return err
	}
	return rec.WriteChain(out.res.DER)
}

// report prints the installed certificate and the OpenVPN hook.
func report(leafDER []byte) error {
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return fmt.Errorf("issued certificate does not parse: %w", err)
	}
	tp := cngstore.Thumbprint(leafDER)
	fmt.Printf("Enrolled: %s (expires %s)\n", leaf.Subject.CommonName, leaf.NotAfter.UTC().Format(time.RFC3339))
	fmt.Printf("Installed in CurrentUser\\My, thumbprint %s — consumers pick it up immediately.\n", tp)
	fmt.Printf("OpenVPN: cryptoapicert \"THUMB:%s\"\n", tp)
	return nil
}
