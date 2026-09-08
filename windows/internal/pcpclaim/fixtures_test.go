package pcpclaim_test

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ne-bknn/nailed/windows/internal/pcpclaim"
)

// The fixtures are real NCryptCreateClaim output from the Windows test VM
// (testdata/README.md). They pin the envelopes container.go implements and
// let the signatures inside be verified under the real AIK.

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name)) //nolint:gosec // G304: test fixtures
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixtureAIK(t *testing.T) (*pcpclaim.IdentityBinding, *pcpclaim.RSAPublic) {
	t.Helper()
	ib, err := pcpclaim.ParseIdentityBinding(fixture(t, "identity-binding.bin"))
	if err != nil {
		t.Fatalf("identity binding: %v", err)
	}
	aik, err := pcpclaim.ParseRSAPublic(ib.Public)
	if err != nil {
		t.Fatalf("AIK public: %v", err)
	}
	return ib, aik
}

func TestFixtureAIK(t *testing.T) {
	ib, aik := fixtureAIK(t)
	if aik.Scheme != pcpclaim.AlgRSASSA || aik.SchemeHash != pcpclaim.AlgSHA1 {
		t.Fatalf("AIK scheme %#x/%#x, want RSASSA/SHA-1", aik.Scheme, aik.SchemeHash)
	}
	if aik.Key.Size() != 256 || aik.Key.E != 65537 || aik.NameAlg != pcpclaim.AlgSHA256 {
		t.Fatalf("AIK key size %d exponent %d nameAlg %#x", aik.Key.Size(), aik.Key.E, aik.NameAlg)
	}
	alg, err := pcpclaim.COSEAlgRSASSA(aik.SchemeHash)
	if err != nil || alg != pcpclaim.COSEAlgRS1 {
		t.Fatalf("COSE alg %d, %v; want RS1", alg, err)
	}
	// The binding's own attest is the AIK's creation certificate, signed by
	// the AIK itself with a proper TPMT_SIGNATURE.
	a, err := pcpclaim.ParseAttest(ib.Attest)
	if err != nil || a.Type != pcpclaim.TPMSTAttestCreation {
		t.Fatalf("binding attest: %v, type %#x", err, a.Type)
	}
	sig, err := pcpclaim.ParseSignature(ib.Signature)
	if err != nil {
		t.Fatalf("binding signature: %v", err)
	}
	if err := pcpclaim.VerifyRSASSA(aik.Key, sig.Hash, ib.Attest, sig.Sig); err != nil {
		t.Fatalf("binding signature does not verify: %v", err)
	}
}

func TestFixtureAuthorityClaim(t *testing.T) {
	blob := fixture(t, "authority-claim.bin")
	if k := pcpclaim.Sniff(blob); k != pcpclaim.KindContainer {
		t.Fatalf("sniff %v", k)
	}
	inner, c, err := pcpclaim.Unwrap(blob)
	if err != nil || c == nil {
		t.Fatalf("unwrap: %v, container %v", err, c)
	}
	if c.Version != 1 || c.Platform != pcpclaim.PlatformTPM20 || len(c.HeaderExtra) != 0 ||
		len(c.KeyAttestation) != 0 || len(c.Reserved) != 0 || len(c.Trailing) != 0 {
		t.Fatalf("container %+v", c)
	}
	if !bytes.Equal(inner, fixture(t, "identity-binding.bin")) {
		t.Fatal("authority claim payload is not the PCP_TPM12_IDBINDING property")
	}
	if !bytes.Equal(c.Encode(), blob) {
		t.Fatal("container re-encoding differs")
	}
}

func TestFixtureSubjectClaim(t *testing.T) {
	blob := fixture(t, "subject-claim.bin")
	nonce, err := hex.DecodeString(strings.TrimSpace(string(fixture(t, "subject-claim.nonce"))))
	if err != nil {
		t.Fatal(err)
	}
	inner, c, err := pcpclaim.Unwrap(blob)
	if err != nil || c == nil || len(c.IdentityBinding) != 0 || !bytes.Equal(c.Encode(), blob) {
		t.Fatalf("unwrap: %v, container %+v", err, c)
	}
	if pcpclaim.Sniff(inner) != pcpclaim.KindKeyAttestation {
		t.Fatalf("inner kind %v", pcpclaim.Sniff(inner))
	}
	k, err := pcpclaim.ParseKeyAttestation(inner)
	if err != nil {
		t.Fatalf("key attestation: %v", err)
	}
	if k.Platform != pcpclaim.PlatformTPM20 || len(k.HeaderExtra) != 0 || len(k.Trailing) != 0 {
		t.Fatalf("key attestation header: platform %d, extra %d, trailing %d", k.Platform, len(k.HeaderExtra), len(k.Trailing))
	}

	// certInfo: a bare TPMS_ATTEST of type certify whose extraData is the nonce verbatim.
	if _, prefixed := pcpclaim.StripSizePrefix(k.KeyAttest); prefixed {
		t.Fatal("keyAttest carries a TPM2B prefix")
	}
	a, err := pcpclaim.ParseAttest(k.KeyAttest)
	if err != nil || a.Type != pcpclaim.TPMSTAttestCertify {
		t.Fatalf("attest: %v, type %#x", err, a.Type)
	}
	if !bytes.Equal(a.ExtraData, nonce) {
		t.Fatalf("extraData %x != nonce %x", a.ExtraData, nonce)
	}

	// pubArea: inside the PCP key blob; its name is what was certified.
	kb, err := pcpclaim.ParseKeyBlob(k.KeyBlob)
	if err != nil {
		t.Fatalf("key blob: %v", err)
	}
	if kb.PCPType != pcpclaim.PlatformTPM20 || !bytes.Equal(kb.Encode(), k.KeyBlob) {
		t.Fatalf("key blob: pcpType %d, round trip %v", kb.PCPType, bytes.Equal(kb.Encode(), k.KeyBlob))
	}
	pub, err := kb.PublicArea()
	if err != nil {
		t.Fatal(err)
	}
	ecc, err := pcpclaim.ParseECCPublic(pub)
	if err != nil || ecc.Curve != pcpclaim.ECCNistP256 || len(ecc.X) != 32 || len(ecc.Y) != 32 {
		t.Fatalf("identity public: %v, %+v", err, ecc)
	}
	ci, err := a.Certify()
	if err != nil {
		t.Fatal(err)
	}
	name, err := pcpclaim.ObjectName(pub)
	if err != nil || !bytes.Equal(ci.Name, name) {
		t.Fatalf("certified name %x != Name(pubArea) %x (%v)", ci.Name, name, err)
	}

	// sig: bare PKCS#1 v1.5 over SHA-1(certInfo) by the AIK.
	_, aik := fixtureAIK(t)
	sig, err := pcpclaim.ParseKeySignature(k.Signature, aik)
	if err != nil || sig.Alg != pcpclaim.AlgRSASSA || sig.Hash != pcpclaim.AlgSHA1 {
		t.Fatalf("signature: %v, %#x/%#x", err, sig.Alg, sig.Hash)
	}
	if verr := pcpclaim.VerifyRSASSA(aik.Key, sig.Hash, k.KeyAttest, sig.Sig); verr != nil {
		t.Fatalf("certify signature does not verify under the AIK: %v", verr)
	}
	if verr := pcpclaim.VerifyRSASSA(aik.Key, pcpclaim.AlgSHA256, k.KeyAttest, sig.Sig); verr == nil {
		t.Fatal("certify signature verified under SHA-256; the AIK scheme is SHA-1")
	}
	der, err := sig.DER()
	if err != nil || !bytes.Equal(der, k.Signature) {
		t.Fatalf("DER form of a raw RSASSA signature must be the signature itself: %v", err)
	}
}

func TestFixturePlatformClaim(t *testing.T) {
	blob := fixture(t, "platform-claim.bin")
	if k := pcpclaim.Sniff(blob); k != pcpclaim.KindPlatformClaim {
		t.Fatalf("sniff %v", k)
	}
	p, err := pcpclaim.ParsePlatformClaim(blob)
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != 0 || p.HashAlg != uint32(pcpclaim.AlgSHA256) || len(p.Trailing) != 0 || !bytes.Equal(p.Encode(), blob) {
		t.Fatalf("platform claim header %+v", p)
	}
	pcrs, err := p.PCRs()
	if err != nil || len(pcrs) != 24 {
		t.Fatalf("PCRs: %v, %d", err, len(pcrs))
	}
	a, err := pcpclaim.ParseAttest(p.Quote)
	if err != nil || a.Type != pcpclaim.TPMSTAttestQuote {
		t.Fatalf("quote attest: %v, type %#x", err, a.Type)
	}
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	if !bytes.Equal(a.ExtraData, nonce) {
		t.Fatalf("quote extraData %x is not the nonce", a.ExtraData)
	}
	q, err := a.Quote()
	if err != nil {
		t.Fatal(err)
	}
	want := make([]int, 16)
	for i := range want {
		want[i] = i
	}
	if len(q.PCRSelect) != 1 || q.PCRSelect[0].Hash != pcpclaim.AlgSHA256 || !slices.Equal(q.PCRSelect[0].Selected(), want) {
		t.Fatalf("pcrSelect %+v", q.PCRSelect)
	}
	// pcrDigest is SHA-1 (the AIK's scheme hash) over the selected SHA-256 values.
	h, err := pcpclaim.HashFor(pcpclaim.AlgSHA1) // the AIK's scheme hash
	if err != nil {
		t.Fatal(err)
	}
	sum := h.New()
	for _, i := range want {
		sum.Write(pcrs[i])
	}
	if !bytes.Equal(q.PCRDigest, sum.Sum(nil)) {
		t.Fatalf("pcrDigest %x != SHA-1 of the selected PCRs", q.PCRDigest)
	}
	_, aik := fixtureAIK(t)
	sig, err := pcpclaim.ParseSignature(p.Signature)
	if err != nil || sig.Alg != pcpclaim.AlgRSASSA || sig.Hash != pcpclaim.AlgSHA1 {
		t.Fatalf("quote signature: %v, %#x/%#x", err, sig.Alg, sig.Hash)
	}
	if err := pcpclaim.VerifyRSASSA(aik.Key, sig.Hash, p.Quote, sig.Sig); err != nil {
		t.Fatalf("quote signature does not verify under the AIK: %v", err)
	}
}

func TestUnwrapPassesBareBlobsThrough(t *testing.T) {
	bare := (&pcpclaim.KeyAttestation{Platform: 2, KeyAttest: []byte{1}}).Encode()
	inner, c, err := pcpclaim.Unwrap(bare)
	if err != nil || c != nil || !bytes.Equal(inner, bare) {
		t.Fatalf("unwrap(bare) = %x, %v, %v", inner, c, err)
	}
}
