//go:build windows

package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/ne-bknn/nailed/windows/internal/cngstore"
	"github.com/ne-bknn/nailed/windows/internal/pcpclaim"
)

// Claim types accepted by attest-claim -type.
const (
	claimPlatform  = "platform"
	claimSubject   = "subject"
	claimAuthority = "authority"
)

// cmdAttestClaim is the Phase 4 debug command: it runs NCryptCreateClaim and
// dumps the raw blob so the layout can be studied on real hardware, then
// prints what internal/pcpclaim makes of it. Nothing is sent to the RA.
func cmdAttestClaim(args []string) error {
	fs := flag.NewFlagSet("attest-claim", flag.ExitOnError)
	out := fs.String("o", "", "write the raw claim blob to FILE (required)")
	typ := fs.String("type", claimPlatform,
		"claim type: platform (NCRYPT_CLAIM_PLATFORM quote by the AIK), "+
			"subject (NCRYPT_CLAIM_SUBJECT_ONLY: certify of the identity key by the AIK), "+
			"authority (NCRYPT_CLAIM_AUTHORITY_ONLY: the AIK's identity binding)")
	nonceHex := fs.String("nonce", "", "nonce as hex (the claim's NCRYPTBUFFER_*_NONCE parameter)")
	aik := fs.String("aik", cngstore.DefaultAIKName, "AIK container name")
	createAIK := fs.Bool("create-aik", false,
		"create the AIK if missing (RSA-2048, PCP_KEY_USAGE_POLICY = identity key)")
	ekOut := fs.String("ek-cert-out", "", "also dump the EK certificate property (NCRYPT_PCP_EKCERT_PROPERTY) to FILE")
	bindingOut := fs.String("idbinding-out", "", "also dump the AIK's PCP_TPM12_IDBINDING property to FILE")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("attest-claim requires -o FILE")
	}
	nonce, err := hex.DecodeString(*nonceHex)
	if err != nil {
		return fmt.Errorf("-nonce: %w", err)
	}
	if err = ensureAIK(*aik, *createAIK); err != nil {
		return err
	}

	blob, err := createClaim(*typ, *aik, nonce)
	if err != nil {
		return err
	}
	if err := writeOut(*out, blob); err != nil {
		return err
	}
	describeClaim(blob)

	if *ekOut != "" {
		if err := dumpProperty(*ekOut, "EK certificate", cngstore.EKCertificate); err != nil {
			return err
		}
	}
	if *bindingOut != "" {
		binding := func() ([]byte, error) { return cngstore.AIKIdentityBinding(*aik) }
		if err := dumpProperty(*bindingOut, "AIK identity binding", binding); err != nil {
			return err
		}
	}
	return nil
}

func ensureAIK(name string, create bool) error {
	present, err := cngstore.Exists(name)
	if err != nil {
		return err
	}
	if present {
		return nil
	}
	if !create {
		return fmt.Errorf("AIK container %q not found (use -create-aik)", name)
	}
	fmt.Fprintf(os.Stderr, "Creating AIK %q (RSA-2048 identity key) ...\n", name)
	return cngstore.GenerateAIK(name, false)
}

func createClaim(typ, aik string, nonce []byte) ([]byte, error) {
	switch typ {
	case claimPlatform:
		return cngstore.ClaimPlatform(aik, nonce)
	case claimSubject:
		return cngstore.ClaimSubject(cngstore.DefaultKeyName, aik, nonce)
	case claimAuthority:
		return cngstore.ClaimAuthority(aik, nonce)
	default:
		return nil, fmt.Errorf("unknown claim type %q (platform, subject, authority)", typ)
	}
}

// describeClaim prints the pcpclaim reading of the blob: the checklist for
// the hardware verification in the README.
func describeClaim(blob []byte) {
	kind := pcpclaim.Sniff(blob)
	head := blob
	if len(head) > pcpclaim.KeyHeaderSize {
		head = head[:pcpclaim.KeyHeaderSize]
	}
	fmt.Printf("Claim: %d bytes, kind %s, first bytes %x\n", len(blob), kind, head)
	switch kind {
	case pcpclaim.KindKeyAttestation:
		k, err := pcpclaim.ParseKeyAttestation(blob)
		if err != nil {
			fmt.Printf("  parse: %v\n", err)
			return
		}
		fmt.Printf("  platform %d, header extra %d bytes, trailing %d bytes\n",
			k.Platform, len(k.HeaderExtra), len(k.Trailing))
		describeAttest("keyAttest", k.KeyAttest)
		describeSignature(k.Signature)
		describePublic("keyBlob", k.KeyBlob)
	case pcpclaim.KindPlatformAttestation:
		p, err := pcpclaim.ParsePlatformAttestation(blob)
		if err != nil {
			fmt.Printf("  parse: %v\n", err)
			return
		}
		fmt.Printf("  platform %d, header extra %d bytes, pcrValues %d bytes, log %d bytes, trailing %d bytes\n",
			p.Platform, len(p.HeaderExtra), len(p.PCRValues), len(p.Log), len(p.Trailing))
		describeAttest("quote", p.Quote)
		describeSignature(p.Signature)
	default:
		fmt.Println("  unknown magic: not a TpmAtt.h blob — inspect the dump by hand")
	}
}

func describeAttest(name string, b []byte) {
	_, prefixed := pcpclaim.StripSizePrefix(b)
	typ, ok := pcpclaim.AttestType(b)
	fmt.Printf("  %s %d bytes: TPMS_ATTEST magic %v, type %#x, TPM2B size prefix %v\n", name, len(b), ok, typ, prefixed)
}

func describeSignature(b []byte) {
	sig, err := pcpclaim.ParseSignature(b)
	if err != nil {
		fmt.Printf("  signature %d bytes: not a TPMT_SIGNATURE (%v)\n", len(b), err)
		return
	}
	der, err := sig.DER()
	fmt.Printf("  signature %d bytes: TPMT_SIGNATURE alg %#x hash %#x; docs §1.1 sig encoding: %d bytes (%v)\n",
		len(b), sig.Alg, sig.Hash, len(der), err)
}

func describePublic(name string, b []byte) {
	inner, prefixed := pcpclaim.StripSizePrefix(b)
	fmt.Printf("  %s %d bytes: TPM2B size prefix %v, TPMT_PUBLIC candidate %d bytes\n",
		name, len(b), prefixed, len(inner))
}

// dumpProperty fetches a provider property and writes it to path.
func dumpProperty(path, what string, fetch func() ([]byte, error)) error {
	data, err := fetch()
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if err := writeOut(path, data); err != nil {
		return err
	}
	fmt.Printf("%s: %d bytes written to %s\n", what, len(data), path)
	return nil
}
