package attobj_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/enroll/attobj"
)

// Generators shared by the properties below. They stay deliberately broad:
// the codec must round-trip any byte content, including empty fields where
// the format allows them.

func genBytes(minSize int) hegel.Generator[[]byte] { return hegel.Binary(minSize, -1) }

func genTPMStatement() hegel.Generator[*attobj.TPMStatement] {
	return hegel.Composite(func(tc hegel.TestCase) *attobj.TPMStatement {
		st := &attobj.TPMStatement{
			Version:  attobj.TPMVersion,
			Alg:      hegel.Draw(tc, hegel.SampledFrom([]int64{attobj.AlgES256, attobj.AlgRS256})),
			Sig:      hegel.Draw(tc, genBytes(1)),
			CertInfo: hegel.Draw(tc, genBytes(1)),
			PubArea:  hegel.Draw(tc, genBytes(1)),
		}
		if hegel.Draw(tc, hegel.Booleans()) {
			st.X5c = hegel.Draw(tc, hegel.Lists(genBytes(1)).MinSize(1).MaxSize(4))
		}
		return st
	})
}

func genAuthData() hegel.Generator[*attobj.AuthData] {
	return hegel.Composite(func(tc hegel.TestCase) *attobj.AuthData {
		ad := &attobj.AuthData{
			RPIDHash:  hegel.Draw(tc, hegel.Binary(32, 32)),
			SignCount: hegel.Draw(tc, hegel.Integers[uint32](0, math.MaxUint32)),
			Flags:     hegel.Draw(tc, hegel.Integers[uint8](0, 0xFF)) &^ (attobj.FlagAttestedCredentialData | attobj.FlagExtensionData),
		}
		if hegel.Draw(tc, hegel.Booleans()) {
			ad.Flags |= attobj.FlagAttestedCredentialData
			ad.AAGUID = hegel.Draw(tc, hegel.Binary(16, 16))
			ad.CredentialID = hegel.Draw(tc, hegel.Binary(0, 0xFFFF))
			// The credential key is one CBOR item; a byte string is the
			// simplest well-formed one and exercises the length scan.
			ad.CredentialPublicKey = cborBytes(hegel.Draw(tc, genBytes(0)))
		}
		if hegel.Draw(tc, hegel.Booleans()) {
			ad.Flags |= attobj.FlagExtensionData
			ad.Extensions = cborBytes(hegel.Draw(tc, genBytes(0)))
		}
		return ad
	})
}

// cborBytes encodes b as a definite-length CBOR byte string.
func cborBytes(b []byte) []byte {
	n := uint64(len(b))
	hdr := make([]byte, 0, 5+len(b))
	switch {
	case n < 24:
		hdr = append(hdr, 0x40|byte(n))
	case n <= 0xFF:
		hdr = append(hdr, 0x58, byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, 0x59, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x5A, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	return append(hdr, b...)
}

func TestTPMObjectRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		st := hegel.Draw(ht, genTPMStatement())
		raw, err := attobj.EncodeTPM(st)
		if err != nil {
			ht.Fatalf("encode: %v", err)
		}
		obj, err := attobj.Decode(raw)
		if err != nil {
			ht.Fatalf("decode: %v", err)
		}
		if obj.Format != attobj.FormatTPM || obj.AuthData != nil {
			ht.Fatalf("envelope: fmt=%q authData=%x", obj.Format, obj.AuthData)
		}
		got, err := obj.TPM()
		if err != nil {
			ht.Fatalf("statement: %v", err)
		}
		if got.Version != st.Version || got.Alg != st.Alg ||
			!bytes.Equal(got.Sig, st.Sig) || !bytes.Equal(got.CertInfo, st.CertInfo) ||
			!bytes.Equal(got.PubArea, st.PubArea) || len(got.X5c) != len(st.X5c) {
			ht.Fatalf("round trip mismatch: %+v != %+v", got, st)
		}
		for i := range st.X5c {
			if !bytes.Equal(got.X5c[i], st.X5c[i]) {
				ht.Fatalf("x5c[%d] mismatch", i)
			}
		}
		// Canonical encoding is deterministic: re-encoding yields the same bytes.
		again, err := attobj.EncodeTPM(got)
		if err != nil || !bytes.Equal(again, raw) {
			ht.Fatalf("re-encode differs (err=%v)", err)
		}
		if _, err := obj.AppleAppAttest(); err == nil {
			ht.Fatal("tpm object decoded as apple-appattest")
		}
	})
}

func TestAppleObjectRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		st := &attobj.AppleAppAttestStatement{
			X5c:     hegel.Draw(ht, hegel.Lists(genBytes(1)).MinSize(1).MaxSize(3)),
			Receipt: hegel.Draw(ht, genBytes(0)),
		}
		authData := hegel.Draw(ht, genBytes(1))
		raw, err := attobj.EncodeAppleAppAttest(st, authData)
		if err != nil {
			ht.Fatalf("encode: %v", err)
		}
		obj, err := attobj.Decode(raw)
		if err != nil {
			ht.Fatalf("decode: %v", err)
		}
		if !bytes.Equal(obj.AuthData, authData) {
			ht.Fatal("authData mismatch")
		}
		got, err := obj.AppleAppAttest()
		if err != nil {
			ht.Fatalf("statement: %v", err)
		}
		if len(got.X5c) != len(st.X5c) || !bytes.Equal(got.Receipt, st.Receipt) {
			ht.Fatalf("round trip mismatch")
		}
		if _, err := obj.TPM(); err == nil {
			ht.Fatal("apple object decoded as tpm")
		}
	})
}

func TestAppleAssertionRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		a := &attobj.AppleAssertion{
			Signature:         hegel.Draw(ht, genBytes(1)),
			AuthenticatorData: hegel.Draw(ht, genBytes(1)),
		}
		raw, err := attobj.EncodeAppleAssertion(a)
		if err != nil {
			ht.Fatalf("encode: %v", err)
		}
		got, err := attobj.DecodeAppleAssertion(raw)
		if err != nil {
			ht.Fatalf("decode: %v", err)
		}
		if !bytes.Equal(got.Signature, a.Signature) || !bytes.Equal(got.AuthenticatorData, a.AuthenticatorData) {
			ht.Fatal("round trip mismatch")
		}
	})
}

func TestDecodeNeverPanics(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		raw := hegel.Draw(ht, genBytes(0))
		obj, err := attobj.Decode(raw)
		switch {
		case err == nil:
			// Whatever decoded must be re-encodable; the typed accessors
			// must not panic either.
			if _, encErr := attobj.Encode(obj); encErr != nil {
				ht.Fatalf("decoded object does not re-encode: %v", encErr)
			}
			_, _ = obj.TPM()
			_, _ = obj.AppleAppAttest()
		case !errors.Is(err, attobj.ErrMalformed):
			ht.Fatalf("error is not ErrMalformed: %v", err)
		}
		_, _ = attobj.DecodeAppleAssertion(raw)
		_, _ = attobj.ParseAuthData(raw)
		_, _ = attobj.ParseCOSEP256(raw)
	})
}

func TestAuthDataRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		ad := hegel.Draw(ht, genAuthData())
		raw, err := ad.Encode()
		if err != nil {
			ht.Fatalf("encode: %v", err)
		}
		got, err := attobj.ParseAuthData(raw)
		if err != nil {
			ht.Fatalf("parse: %v", err)
		}
		if !bytes.Equal(got.RPIDHash, ad.RPIDHash) || got.Flags != ad.Flags || got.SignCount != ad.SignCount ||
			!bytes.Equal(got.AAGUID, ad.AAGUID) || !bytes.Equal(got.CredentialID, ad.CredentialID) ||
			!bytes.Equal(got.CredentialPublicKey, ad.CredentialPublicKey) || !bytes.Equal(got.Extensions, ad.Extensions) {
			ht.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, ad)
		}
		// Any truncation of well-formed authData must be rejected, never
		// silently accepted with partial fields.
		if len(raw) > 0 {
			cut := hegel.Draw(ht, hegel.Integers(0, len(raw)-1))
			if _, err := attobj.ParseAuthData(raw[:cut]); err == nil {
				ht.Fatalf("truncated authData (%d of %d bytes) parsed", cut, len(raw))
			}
		}
	})
}

func TestCOSEP256RoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		// Keys come from the real generator; hegel drives which of a small
		// pool is used so failures shrink to a stable key.
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			ht.Fatal(err)
		}
		raw, err := attobj.EncodeCOSEP256(&priv.PublicKey)
		if err != nil {
			ht.Fatalf("encode: %v", err)
		}
		got, err := attobj.ParseCOSEP256(raw)
		if err != nil {
			ht.Fatalf("parse: %v", err)
		}
		if !got.Equal(&priv.PublicKey) {
			ht.Fatal("key mismatch")
		}
		id, err := attobj.AppleKeyID(got)
		if err != nil || len(id) != 32 {
			ht.Fatalf("key id: %x (%v)", id, err)
		}
		// Flipping any bit of a coordinate must not yield the same key: the
		// coordinates are carried verbatim, so locate them in the encoding.
		point, err := got.Bytes()
		if err != nil {
			ht.Fatal(err)
		}
		coord := point[1:]
		off := bytes.Index(raw, coord[:32])
		if off < 0 {
			ht.Fatal("x coordinate not found verbatim in COSE encoding")
		}
		i := hegel.Draw(ht, hegel.Integers(0, 31))
		if hegel.Draw(ht, hegel.Booleans()) {
			off = bytes.Index(raw, coord[32:])
			if off < 0 {
				ht.Fatal("y coordinate not found verbatim in COSE encoding")
			}
		}
		mut := bytes.Clone(raw)
		mut[off+i] ^= 1 << hegel.Draw(ht, hegel.Integers(0, 7))
		if k2, err := attobj.ParseCOSEP256(mut); err == nil && k2.Equal(got) {
			ht.Fatalf("bit flip at %d parsed to the same key", off+i)
		}
	}, hegel.WithTestCases(50))
}

func TestHardwareModuleRoundTrip(t *testing.T) {
	genOID := hegel.Composite(func(tc hegel.TestCase) string {
		arc := hegel.Draw(tc, hegel.Integers(0, 2))
		var second int
		if arc < 2 {
			second = hegel.Draw(tc, hegel.Integers(0, 39))
		} else {
			second = hegel.Draw(tc, hegel.Integers(0, math.MaxInt32))
		}
		tail := hegel.Draw(tc, hegel.Lists(hegel.Integers(0, math.MaxInt32)).MaxSize(12))
		parts := make([]string, 0, 2+len(tail))
		parts = append(parts, strconv.Itoa(arc), strconv.Itoa(second))
		for _, c := range tail {
			parts = append(parts, strconv.Itoa(c))
		}
		return strings.Join(parts, ".")
	})
	hegel.Test(t, func(ht *hegel.T) {
		serial := hegel.Draw(ht, hegel.Text().MinSize(1).ExcludeCharacters("/"))
		hm := attobj.HardwareModule{Serial: serial}
		if hegel.Draw(ht, hegel.Booleans()) {
			hm.HWType = hegel.Draw(ht, genOID)
		}
		got, err := attobj.ParseHardwareModule(hm.String())
		if err != nil {
			ht.Fatalf("parse(%q): %v", hm.String(), err)
		}
		if got != hm {
			ht.Fatalf("round trip: %+v != %+v", got, hm)
		}
		// A second slash anywhere makes the value invalid (the serial may not
		// contain one and the OID grammar has none).
		if _, err := attobj.ParseHardwareModule(hm.String() + "/1.2"); err == nil && hm.HWType != "" {
			ht.Fatal("value with two slashes parsed")
		}
	})
}

func TestHardwareModuleRejectsGarbage(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		v := hegel.Draw(ht, hegel.Text())
		hm, err := attobj.ParseHardwareModule(v)
		if err != nil {
			if !errors.Is(err, attobj.ErrInvalidIdentifier) {
				ht.Fatalf("error is not ErrInvalidIdentifier: %v", err)
			}
			return
		}
		// Whatever parses must be canonical: formatting gives the input back
		// and validates.
		if hm.String() != v || hm.Validate() != nil || strings.Count(v, "/") > 1 || hm.Serial == "" {
			ht.Fatalf("non-canonical parse of %q: %+v", v, hm)
		}
	})
}

func TestIdentifierHelpersAreValid(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		pub := hegel.Draw(ht, genBytes(0))
		tpm := attobj.TPMIdentifier(pub)
		if tpm.Validate() != nil || tpm.HWType != attobj.OIDTPM || len(tpm.Serial) != 64 {
			ht.Fatalf("tpm identifier %+v", tpm)
		}
		keyID := hegel.Draw(ht, hegel.Binary(32, 32))
		apple := attobj.AppleIdentifier(keyID)
		if apple.Validate() != nil || apple.HWType != attobj.OIDAppAttest || len(apple.Serial) != 64 {
			ht.Fatalf("apple identifier %+v", apple)
		}
		if _, err := attobj.ParseHardwareModule(tpm.String()); err != nil {
			ht.Fatal(err)
		}
	})
}

func TestChallengeResponseRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		st := hegel.Draw(ht, genTPMStatement())
		raw, err := attobj.EncodeTPM(st)
		if err != nil {
			ht.Fatal(err)
		}
		var spki, assertion []byte
		withBinding := hegel.Draw(ht, hegel.Booleans())
		if withBinding {
			spki = hegel.Draw(ht, genBytes(1))
			assertion, err = attobj.EncodeAppleAssertion(&attobj.AppleAssertion{
				Signature:         hegel.Draw(ht, genBytes(1)),
				AuthenticatorData: hegel.Draw(ht, genBytes(1)),
			})
			if err != nil {
				ht.Fatal(err)
			}
		}
		payload, err := json.Marshal(attobj.NewChallengeResponse(raw, spki, assertion))
		if err != nil {
			ht.Fatal(err)
		}
		dec, err := attobj.ParseChallengeResponse(payload)
		if err != nil {
			ht.Fatalf("parse: %v", err)
		}
		if dec.Object.Format != attobj.FormatTPM {
			ht.Fatal("format lost")
		}
		if withBinding != (dec.KeyBindingAssertion != nil) || !bytes.Equal(dec.KeyBindingSPKI, spki) {
			ht.Fatalf("binding round trip: with=%v got=%+v", withBinding, dec)
		}
	})
}

func TestChallengeResponseIgnoresUnknownFields(t *testing.T) {
	raw, err := attobj.EncodeTPM(&attobj.TPMStatement{
		Version: attobj.TPMVersion, Alg: attobj.AlgES256, Sig: []byte{1}, CertInfo: []byte{2}, PubArea: []byte{3},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := attobj.NewChallengeResponse(raw, nil, nil)
	payload := []byte(`{"attObj":"` + r.AttObj + `","futureField":{"x":1}}`)
	if _, err := attobj.ParseChallengeResponse(payload); err != nil {
		t.Fatalf("unknown field rejected: %v", err)
	}
}

func TestHashesAreDeterministicAndDistinct(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		ka := hegel.Draw(ht, hegel.Text())
		spki := hegel.Draw(ht, genBytes(0))
		authData := hegel.Draw(ht, genBytes(0))
		h1 := attobj.KeyAuthorizationHash(ka)
		if !bytes.Equal(h1, attobj.KeyAuthorizationHash(ka)) || len(h1) != 32 {
			ht.Fatal("key authorization hash unstable")
		}
		if bytes.Equal(attobj.KeyBindingClientDataHash(ka, spki), h1) && len(spki) > 0 {
			ht.Fatal("binding hash ignores spki")
		}
		n := attobj.AppleNonce(authData, h1)
		if len(n) != 32 || bytes.Equal(n, attobj.AppleNonce(append([]byte{0}, authData...), h1)) {
			ht.Fatal("apple nonce ignores authData prefix")
		}
	})
}

// Native fuzz targets: the CI fuzz smoke job runs them (FUZZ_TARGETS).

func FuzzDecode(f *testing.F) {
	seed, _ := attobj.EncodeTPM(&attobj.TPMStatement{
		Version: attobj.TPMVersion, Alg: attobj.AlgES256, Sig: []byte{1}, CertInfo: []byte{2}, PubArea: []byte{3},
	})
	f.Add(seed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		obj, err := attobj.Decode(raw)
		if err != nil {
			return
		}
		if _, err := attobj.Encode(obj); err != nil {
			t.Fatalf("decoded object does not re-encode: %v", err)
		}
		_, _ = obj.TPM()
		_, _ = obj.AppleAppAttest()
	})
}

func FuzzParseAuthData(f *testing.F) {
	f.Add(make([]byte, 37))
	f.Fuzz(func(t *testing.T, raw []byte) {
		ad, err := attobj.ParseAuthData(raw)
		if err != nil {
			return
		}
		again, err := ad.Encode()
		if err != nil {
			t.Fatalf("parsed authData does not re-encode: %v", err)
		}
		if !bytes.Equal(again, raw) {
			t.Fatalf("authData not canonical: %x != %x", again, raw)
		}
	})
}

func FuzzParseHardwareModule(f *testing.F) {
	f.Add("abc/1.3.6.1.4.1.64266.2.1")
	f.Add("abc")
	f.Add("/1.2")
	f.Fuzz(func(t *testing.T, v string) {
		hm, err := attobj.ParseHardwareModule(v)
		if err != nil {
			return
		}
		if hm.String() != v {
			t.Fatalf("non-canonical: %q -> %+v", v, hm)
		}
	})
}
