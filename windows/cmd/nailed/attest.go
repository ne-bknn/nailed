//go:build windows

package main

import (
	"bytes"
	"crypto/ecdsa"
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

// cmdAttestClaim is the Phase 4 debug command: it runs NCryptCreateClaim,
// dumps the raw blob, and prints what internal/pcpclaim makes of it —
// including whether the AIK's signature verifies and the nonce came back —
// so the README checklist items 10–13 are self-checking. Nothing is sent to
// the RA.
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
	ekOut := fs.String("ek-cert-out", "", "also dump the EK certificate (read from NV over TBS) to FILE")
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
	describeClaim(blob, nonce, *aik)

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

// describeClaim prints the pcpclaim reading of the blob and checks it against
// the AIK and the nonce — the hardware checklist items 10–12 in one go.
func describeClaim(blob, nonce []byte, aikName string) {
	kind := pcpclaim.Sniff(blob)
	head := blob
	if len(head) > pcpclaim.ContainerHeaderSize {
		head = head[:pcpclaim.ContainerHeaderSize]
	}
	fmt.Printf("Claim: %d bytes, kind %s, first bytes %x\n", len(blob), kind, head)
	aik := loadAIK(aikName)

	inner, container, err := pcpclaim.Unwrap(blob)
	if err != nil {
		fmt.Printf("  container: %v\n", err)
		return
	}
	if container != nil {
		fmt.Printf("  container: version %d, platform %d, "+
			"sections binding %d / key-attestation %d / reserved %d bytes\n",
			container.Version, container.Platform,
			len(container.IdentityBinding), len(container.KeyAttestation), len(container.Reserved))
		if len(container.KeyAttestation) == 0 && len(container.IdentityBinding) > 0 {
			describeBinding(inner)
			return
		}
	}
	switch pcpclaim.Sniff(inner) {
	case pcpclaim.KindKeyAttestation:
		describeKeyAttestation(inner, nonce, aik)
	case pcpclaim.KindPlatformClaim:
		describePlatformClaim(inner, nonce, aik)
	case pcpclaim.KindPlatformAttestation:
		describeLegacyPlatform(inner)
	case pcpclaim.KindContainer, pcpclaim.KindKeyBlob, pcpclaim.KindUnknown:
		fmt.Println("  unknown magic: not a claim this build knows — inspect the dump by hand")
	}
}

// loadAIK returns the AIK's public key from its identity binding, or nil
// (with a note) when it cannot be read.
func loadAIK(name string) *pcpclaim.RSAPublic {
	binding, err := cngstore.AIKIdentityBinding(name)
	if err != nil {
		fmt.Printf("  AIK: identity binding unavailable (%v); signatures not verified\n", err)
		return nil
	}
	ib, err := pcpclaim.ParseIdentityBinding(binding)
	if err != nil {
		fmt.Printf("  AIK: identity binding: %v; signatures not verified\n", err)
		return nil
	}
	aik, err := pcpclaim.ParseRSAPublic(ib.Public)
	if err != nil {
		fmt.Printf("  AIK: public area: %v; signatures not verified\n", err)
		return nil
	}
	return aik
}

func describeKeyAttestation(blob, nonce []byte, aik *pcpclaim.RSAPublic) {
	k, err := pcpclaim.ParseKeyAttestation(blob)
	if err != nil {
		fmt.Printf("  key attestation: %v\n", err)
		return
	}
	fmt.Printf("  key attestation: platform %d, keyAttest %d, signature %d, keyBlob %d bytes\n",
		k.Platform, len(k.KeyAttest), len(k.Signature), len(k.KeyBlob))
	attest := describeAttest("certInfo", k.KeyAttest, nonce)
	pub := describeKeyBlob(k.KeyBlob, attest)
	describeSignature("sig", k.KeyAttest, k.Signature, aik, true)
	if pub != nil {
		fmt.Printf("  identity: public key matches the %s container: %v\n",
			cngstore.DefaultKeyName, matchesIdentity(pub))
	}
}

// describeAttest prints a TPMS_ATTEST header and whether extraData is the
// nonce; it returns the parsed structure for further checks.
func describeAttest(what string, b, nonce []byte) *pcpclaim.Attest {
	a, err := pcpclaim.ParseAttest(b)
	if err != nil {
		fmt.Printf("  %s: %v\n", what, err)
		return nil
	}
	_, prefixed := pcpclaim.StripSizePrefix(b)
	nonceOK := len(nonce) > 0 && bytes.Equal(a.ExtraData, nonce)
	fmt.Printf("  %s: TPMS_ATTEST type %#x (%s), TPM2B size prefix %v, extraData %d bytes, matches nonce: %v\n",
		what, a.Type, attestTypeName(a.Type), prefixed, len(a.ExtraData), nonceOK)
	return a
}

func attestTypeName(typ uint16) string {
	switch typ {
	case pcpclaim.TPMSTAttestCertify:
		return "certify"
	case pcpclaim.TPMSTAttestQuote:
		return "quote"
	case pcpclaim.TPMSTAttestCreation:
		return "creation"
	default:
		return "other"
	}
}

// describeKeyBlob prints the attested key's public area from the PCP key
// blob and checks the certified name against it.
func describeKeyBlob(blob []byte, attest *pcpclaim.Attest) *pcpclaim.ECCPublic {
	kb, err := pcpclaim.ParseKeyBlob(blob)
	if err != nil {
		fmt.Printf("  pubArea: %v\n", err)
		return nil
	}
	pub, err := kb.PublicArea()
	if err != nil {
		fmt.Printf("  pubArea: %v\n", err)
		return nil
	}
	ecc, err := pcpclaim.ParseECCPublic(pub)
	if err != nil {
		fmt.Printf("  pubArea: PCP key blob type %d, TPMT_PUBLIC %d bytes, not ECC: %v\n", kb.PCPType, len(pub), err)
		return nil
	}
	nameOK := false
	if attest != nil {
		if ci, err := attest.Certify(); err == nil {
			name, err := pcpclaim.ObjectName(pub)
			nameOK = err == nil && bytes.Equal(ci.Name, name)
		}
	}
	fmt.Printf("  pubArea: PCP key blob type %d, TPMT_PUBLIC %d bytes, ECC curve %#x, certified name matches: %v\n",
		kb.PCPType, len(pub), ecc.Curve, nameOK)
	return ecc
}

// describeSignature prints the signature's form and whether it verifies
// under the AIK; bare marks sections the provider writes without a
// TPMT_SIGNATURE (key attestations).
func describeSignature(what string, message, section []byte, aik *pcpclaim.RSAPublic, bare bool) {
	var sig pcpclaim.Signature
	var err error
	if bare {
		sig, err = pcpclaim.ParseKeySignature(section, aik)
	} else {
		sig, err = pcpclaim.ParseSignature(section)
	}
	if err != nil {
		fmt.Printf("  %s: %d bytes, %v\n", what, len(section), err)
		return
	}
	form := "TPMT_SIGNATURE"
	if bare && len(section) == len(sig.Sig) {
		form = "bare"
	}
	verified := "unverified"
	if aik != nil {
		if err := pcpclaim.VerifyRSASSA(aik.Key, sig.Hash, message, sig.Sig); err == nil {
			verified = "verifies under the AIK: true"
		} else {
			verified = "verifies under the AIK: false (" + err.Error() + ")"
		}
	}
	alg, algErr := pcpclaim.COSEAlgRSASSA(sig.Hash)
	algNote := fmt.Sprintf("docs §1.1 alg %d", alg)
	if algErr != nil {
		algNote = algErr.Error()
	}
	fmt.Printf("  %s: %s RSASSA hash %#x (%d bytes), %s — %s\n", what, form, sig.Hash, len(sig.Sig), verified, algNote)
}

// matchesIdentity compares an ECC public area with the identity container's
// key as the provider reports it.
func matchesIdentity(pub *pcpclaim.ECCPublic) bool {
	key, err := cngstore.PublicKey(cngstore.DefaultKeyName)
	if err != nil {
		return false
	}
	return keyMatches(key, pub)
}

// keyMatches compares the uncompressed point (0x04 ‖ X ‖ Y) of both keys.
func keyMatches(key *ecdsa.PublicKey, pub *pcpclaim.ECCPublic) bool {
	point, err := key.Bytes()
	if err != nil {
		return false
	}
	want := append([]byte{uncompressedPointTag}, pub.X...)
	want = append(want, pub.Y...)
	return bytes.Equal(point, want)
}

const uncompressedPointTag = 0x04

func describePlatformClaim(blob, nonce []byte, aik *pcpclaim.RSAPublic) {
	p, err := pcpclaim.ParsePlatformClaim(blob)
	if err != nil {
		fmt.Printf("  platform claim: %v\n", err)
		return
	}
	pcrs, err := p.PCRs()
	if err != nil {
		fmt.Printf("  platform claim: PCR bank: %v\n", err)
		return
	}
	fmt.Printf("  platform claim: bank hash %#x, signature %d, quote %d, PCR values %d bytes (%d PCRs)\n",
		p.HashAlg, len(p.Signature), len(p.Quote), len(p.PCRValues), len(pcrs))
	attest := describeAttest("quote", p.Quote, nonce)
	if attest != nil {
		describeQuote(attest, pcrs, aik)
	}
	describeSignature("sig", p.Quote, p.Signature, aik, false)
}

// describeQuote prints the PCR selection and checks pcrDigest against the
// PCR values under the AIK's scheme hash.
func describeQuote(attest *pcpclaim.Attest, pcrs [][]byte, aik *pcpclaim.RSAPublic) {
	q, err := attest.Quote()
	if err != nil {
		fmt.Printf("  quote: %v\n", err)
		return
	}
	if len(q.PCRSelect) == 0 {
		fmt.Println("  quote: empty PCR selection")
		return
	}
	sel := q.PCRSelect[0]
	digestOK := "unverified (no AIK scheme)"
	if aik != nil {
		h, err := pcpclaim.HashFor(aik.SchemeHash)
		if err == nil {
			sum := h.New()
			for _, i := range sel.Selected() {
				if i < len(pcrs) {
					sum.Write(pcrs[i])
				}
			}
			digestOK = fmt.Sprintf("matches: %v", bytes.Equal(sum.Sum(nil), q.PCRDigest))
		}
	}
	fmt.Printf("  quote: bank %#x PCRs %v, pcrDigest %d bytes over the selected values, %s\n",
		sel.Hash, sel.Selected(), len(q.PCRDigest), digestOK)
}

// describeBinding prints an authority claim's payload: the AIK's identity
// binding, whose creation attest the AIK signed itself.
func describeBinding(b []byte) {
	ib, err := pcpclaim.ParseIdentityBinding(b)
	if err != nil {
		fmt.Printf("  identity binding: %v\n", err)
		return
	}
	aik, err := pcpclaim.ParseRSAPublic(ib.Public)
	if err != nil {
		fmt.Printf("  identity binding: TPMT_PUBLIC %d bytes: %v\n", len(ib.Public), err)
		return
	}
	fmt.Printf("  identity binding: TPMT_PUBLIC %d bytes, RSA-%d, scheme %#x hash %#x, creation data %d bytes\n",
		len(ib.Public), aik.Key.Size()*bitsPerByte, aik.Scheme, aik.SchemeHash, len(ib.CreationData))
	describeAttest("creation", ib.Attest, nil)
	describeSignature("sig", ib.Attest, ib.Signature, aik, false)
}

const bitsPerByte = 8

func describeLegacyPlatform(blob []byte) {
	p, err := pcpclaim.ParsePlatformAttestation(blob)
	if err != nil {
		fmt.Printf("  parse: %v\n", err)
		return
	}
	fmt.Printf("  legacy platform attestation: platform %d, pcrValues %d bytes, quote %d bytes, log %d bytes\n",
		p.Platform, len(p.PCRValues), len(p.Quote), len(p.Log))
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
