package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/ne-bknn/nailed/enroll"
	"github.com/ne-bknn/nailed/linux/identity"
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
	timeout := fs.Duration("timeout", 5*time.Minute, "overall enrollment timeout (includes the browser login)")
	fs.Parse(args)
	if *ra == "" {
		return fmt.Errorf("enroll requires -ra <url>")
	}

	m, err := openManager()
	if err != nil {
		return err
	}
	st, err := m.Status()
	if err != nil {
		return err
	}
	if !st.HasIdentity {
		return fmt.Errorf("no identity — run 'nailed generate-identity' first")
	}
	if err := loginIfNeeded(m, *pinFlag); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	client := &http.Client{Timeout: 30 * time.Second}

	cfg, err := enroll.FetchPortalConfig(ctx, client, *ra)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Logging in via %s ...\n", cfg.Issuer)
	idToken, err := enroll.Login(ctx, enroll.LoginConfig{Issuer: cfg.Issuer, ClientID: cfg.ClientID})
	if err != nil {
		return err
	}
	eab, err := enroll.MintEAB(ctx, client, *ra, idToken, *tier)
	if err != nil {
		return err
	}

	// The ACME account key is a software key: it authenticates the protocol,
	// not the device. Fresh per enrollment for now; persisting it for
	// SSO-less renewal is the Phase 3 lifecycle work.
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	hwID, err := hardwareModuleID(m)
	if err != nil {
		return err
	}
	cn, err := os.Hostname()
	if err != nil || cn == "" {
		cn = "nailed"
	}

	fmt.Fprintf(os.Stderr, "Enrolling (%s) ...\n", *tier)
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
		return err
	}

	if err := m.ImportCertificate(res.DER[0]); err != nil {
		return err
	}
	if *chainOut != "" {
		if err := os.WriteFile(*chainOut, res.ChainPEM(), 0o644); err != nil {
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
