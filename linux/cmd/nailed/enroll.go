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
	"github.com/ne-bknn/nailed/linux/identity"
)

const (
	// EnrollDefaultTimeout bounds the whole enrollment flow, including the
	// interactive browser login.
	enrollDefaultTimeout = 5 * time.Minute
	// EnrollHTTPTimeout bounds each individual RA/ACME HTTP request.
	enrollHTTPTimeout = 30 * time.Second
)

// cmdEnroll runs the self-service flow (ra/PLAN.md §8 tier 1): SSO login →
// EAB → ACME order → CSR signed by the TPM key → import the issued cert into
// the store, where the PKCS#11 module picks it up.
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

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	client := &http.Client{Timeout: enrollHTTPTimeout}

	eab, accountKey, err := enrollLoginAndEAB(ctx, client, *ra, *tier)
	if err != nil {
		return err
	}

	res, err := runEnrollment(ctx, m, *tier, eab, accountKey)
	if err != nil {
		return err
	}

	return installAndReport(m, res, *chainOut)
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

// enrollLoginAndEAB fetches the RA portal config, runs OIDC auth-code+PKCE in
// the browser, exchanges the resulting ID token for a single-use EAB, and
// generates the software ACME account key for the run.
func enrollLoginAndEAB(
	ctx context.Context, client *http.Client, raURL, tier string,
) (enroll.EAB, *ecdsa.PrivateKey, error) {
	cfg, err := enroll.FetchPortalConfig(ctx, client, raURL)
	if err != nil {
		return enroll.EAB{}, nil, err
	}
	fmt.Fprintf(os.Stderr, "Logging in via %s ...\n", cfg.Issuer)
	idToken, err := enroll.Login(ctx, enroll.LoginConfig{Issuer: cfg.Issuer, ClientID: cfg.ClientID})
	if err != nil {
		return enroll.EAB{}, nil, err
	}
	eab, err := enroll.MintEAB(ctx, client, raURL, idToken, tier)
	if err != nil {
		return enroll.EAB{}, nil, err
	}

	// The ACME account key is a software key: it authenticates the protocol,
	// not the device. Fresh per enrollment for now; persisting it for
	// SSO-less renewal is the Phase 3 lifecycle work.
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return enroll.EAB{}, nil, err
	}
	return eab, accountKey, nil
}

// runEnrollment derives the order's hardware-module identifier from the TPM
// public key and runs the ACME order, signing the CSR with the TPM-resident
// key.
func runEnrollment(
	ctx context.Context, m *identity.Manager, tier string, eab enroll.EAB, accountKey *ecdsa.PrivateKey,
) (*enroll.Result, error) {
	hwID, err := hardwareModuleID(m)
	if err != nil {
		return nil, err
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
		// advisory only.
		NewCSR: func() ([]byte, error) { return m.CSR(cn) },
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// installAndReport imports the issued leaf certificate into the store (where
// the PKCS#11 module picks it up immediately), optionally writes the full
// chain to chainOut, and prints a summary.
func installAndReport(m *identity.Manager, res *enroll.Result, chainOut string) error {
	if err := m.ImportCertificate(res.DER[0]); err != nil {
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
	fmt.Printf("Enrolled: %s (expires %s)\n", leaf.Subject.CommonName, leaf.NotAfter.Format(time.RFC3339))
	fmt.Println("The certificate is in the store; PKCS#11 consumers pick it up immediately.")
	return nil
}

// hardwareModuleID derives the order's hardware-module identifier from the
// TPM-resident public key. Interim scheme until Phase 2 attestation provides
// an AK/EK-derived serial — the RA never trusts this value on its own either
// way (ra/PLAN.md §2).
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
