package pcpclaim_test

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"testing"

	"hegel.dev/go/hegel"

	"github.com/ne-bknn/nailed/windows/internal/pcpclaim"
)

// Generators. Sections are arbitrary bytes: the container format does not
// interpret them, so the parser must not either.

func genSection() hegel.Generator[[]byte] { return hegel.Binary(0, 256) }

func genPlatform() hegel.Generator[uint32] {
	return hegel.OneOf(
		hegel.Just(pcpclaim.PlatformTPM12),
		hegel.Just(pcpclaim.PlatformTPM20),
		hegel.Integers[uint32](0, math.MaxUint32),
	)
}

func genKeyAttestation() hegel.Generator[*pcpclaim.KeyAttestation] {
	return hegel.Composite(func(tc hegel.TestCase) *pcpclaim.KeyAttestation {
		return &pcpclaim.KeyAttestation{
			Platform:    hegel.Draw(tc, genPlatform()),
			HeaderExtra: hegel.Draw(tc, hegel.Binary(0, 16)),
			KeyAttest:   hegel.Draw(tc, genSection()),
			Signature:   hegel.Draw(tc, genSection()),
			KeyBlob:     hegel.Draw(tc, genSection()),
			Trailing:    hegel.Draw(tc, hegel.Binary(0, 32)),
		}
	})
}

func genPlatformAttestation() hegel.Generator[*pcpclaim.PlatformAttestation] {
	return hegel.Composite(func(tc hegel.TestCase) *pcpclaim.PlatformAttestation {
		return &pcpclaim.PlatformAttestation{
			Magic: hegel.Draw(tc, hegel.SampledFrom([]uint32{
				pcpclaim.PlatformAttestationMagic, pcpclaim.PlatformAttestationMagic2,
			})),
			Platform:    hegel.Draw(tc, genPlatform()),
			HeaderExtra: hegel.Draw(tc, hegel.Binary(0, 16)),
			PCRValues:   hegel.Draw(tc, genSection()),
			Quote:       hegel.Draw(tc, genSection()),
			Signature:   hegel.Draw(tc, genSection()),
			Log:         hegel.Draw(tc, genSection()),
			Trailing:    hegel.Draw(tc, hegel.Binary(0, 32)),
		}
	})
}

func genSignature() hegel.Generator[pcpclaim.Signature] {
	return hegel.Composite(func(tc hegel.TestCase) pcpclaim.Signature {
		s := pcpclaim.Signature{Hash: hegel.Draw(tc, hegel.Integers[uint16](0, math.MaxUint16))}
		s.Alg = hegel.Draw(tc, hegel.SampledFrom([]uint16{pcpclaim.AlgECDSA, pcpclaim.AlgRSASSA, pcpclaim.AlgRSAPSS}))
		if s.Alg == pcpclaim.AlgECDSA {
			s.R = hegel.Draw(tc, hegel.Binary(0, 66))
			s.S = hegel.Draw(tc, hegel.Binary(0, 66))
		} else {
			s.Sig = hegel.Draw(tc, hegel.Binary(0, 512))
		}
		return s
	})
}

func genIdentityBinding() hegel.Generator[*pcpclaim.IdentityBinding] {
	return hegel.Composite(func(tc hegel.TestCase) *pcpclaim.IdentityBinding {
		return &pcpclaim.IdentityBinding{
			Public:       hegel.Draw(tc, genSection()),
			CreationData: hegel.Draw(tc, genSection()),
			Attest:       hegel.Draw(tc, genSection()),
			Signature:    hegel.Draw(tc, genSection()),
		}
	})
}

func keyEqual(a, b *pcpclaim.KeyAttestation) bool {
	return a.Platform == b.Platform && bytes.Equal(a.HeaderExtra, b.HeaderExtra) &&
		bytes.Equal(a.KeyAttest, b.KeyAttest) && bytes.Equal(a.Signature, b.Signature) &&
		bytes.Equal(a.KeyBlob, b.KeyBlob) && bytes.Equal(a.Trailing, b.Trailing)
}

func platformEqual(a, b *pcpclaim.PlatformAttestation) bool {
	return a.Magic == b.Magic && a.Platform == b.Platform && bytes.Equal(a.HeaderExtra, b.HeaderExtra) &&
		bytes.Equal(a.PCRValues, b.PCRValues) && bytes.Equal(a.Quote, b.Quote) &&
		bytes.Equal(a.Signature, b.Signature) && bytes.Equal(a.Log, b.Log) && bytes.Equal(a.Trailing, b.Trailing)
}

func sigEqual(a, b pcpclaim.Signature) bool {
	return a.Alg == b.Alg && a.Hash == b.Hash && bytes.Equal(a.R, b.R) && bytes.Equal(a.S, b.S) && bytes.Equal(a.Sig, b.Sig)
}

func bindingEqual(a, b *pcpclaim.IdentityBinding) bool {
	return bytes.Equal(a.Public, b.Public) && bytes.Equal(a.CreationData, b.CreationData) &&
		bytes.Equal(a.Attest, b.Attest) && bytes.Equal(a.Signature, b.Signature)
}

// Documentation-level sanity: the little-endian magic bytes are what a hex
// dump of a real blob should start with.

func TestMagicBytes(t *testing.T) {
	cases := map[uint32]string{
		pcpclaim.KeyAttestationMagic:       "KADS",
		pcpclaim.PlatformAttestationMagic:  "PADS",
		pcpclaim.PlatformAttestationMagic2: "PAD2",
	}
	for magic, want := range cases {
		got := string(binary.LittleEndian.AppendUint32(nil, magic))
		if got != want {
			t.Errorf("magic %#x encodes as %q, want %q", magic, got, want)
		}
	}
	if pcpclaim.KeyHeaderSize != 24 || pcpclaim.PlatformHeaderSize != 28 {
		t.Errorf("header sizes = %d/%d, want 24/28", pcpclaim.KeyHeaderSize, pcpclaim.PlatformHeaderSize)
	}
}

// Round trips against the package's own encoder.

func TestKeyAttestationRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		in := hegel.Draw(ht, genKeyAttestation())
		blob := in.Encode()
		if pcpclaim.Sniff(blob) != pcpclaim.KindKeyAttestation {
			ht.Fatalf("sniff = %v", pcpclaim.Sniff(blob))
		}
		out, err := pcpclaim.ParseKeyAttestation(blob)
		if err != nil {
			ht.Fatalf("parse: %v", err)
		}
		if !keyEqual(in, out) {
			ht.Fatalf("round trip mismatch:\n in=%+v\nout=%+v", in, out)
		}
		if !bytes.Equal(out.Encode(), blob) {
			ht.Fatal("re-encoding differs from the original blob")
		}
		if _, err := pcpclaim.ParsePlatformAttestation(blob); !errors.Is(err, pcpclaim.ErrMalformed) {
			ht.Fatalf("platform parser accepted a key blob: %v", err)
		}
	})
}

func TestPlatformAttestationRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		in := hegel.Draw(ht, genPlatformAttestation())
		blob := in.Encode()
		if pcpclaim.Sniff(blob) != pcpclaim.KindPlatformAttestation {
			ht.Fatalf("sniff = %v", pcpclaim.Sniff(blob))
		}
		out, err := pcpclaim.ParsePlatformAttestation(blob)
		if err != nil {
			ht.Fatalf("parse: %v", err)
		}
		if !platformEqual(in, out) {
			ht.Fatalf("round trip mismatch:\n in=%+v\nout=%+v", in, out)
		}
		if !bytes.Equal(out.Encode(), blob) {
			ht.Fatal("re-encoding differs from the original blob")
		}
		if _, err := pcpclaim.ParseKeyAttestation(blob); !errors.Is(err, pcpclaim.ErrMalformed) {
			ht.Fatalf("key parser accepted a platform blob: %v", err)
		}
	})
}

// Truncation: once the trailing bytes are gone, every proper prefix cuts
// into a section or the header and must be rejected.

func TestTruncatedBlobsRejected(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		in := hegel.Draw(ht, genKeyAttestation())
		in.Trailing = nil
		blob := in.Encode()
		cut := hegel.Draw(ht, hegel.Integers(0, len(blob)-1))
		if _, err := pcpclaim.ParseKeyAttestation(blob[:cut]); !errors.Is(err, pcpclaim.ErrMalformed) {
			ht.Fatalf("prefix of %d/%d bytes parsed: %v", cut, len(blob), err)
		}
	})
}

func TestBadHeaderRejected(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		blob := hegel.Draw(ht, genKeyAttestation()).Encode()
		// Wrong magic.
		bad := bytes.Clone(blob)
		binary.LittleEndian.PutUint32(bad, hegel.Draw(ht, hegel.Integers[uint32](0, math.MaxUint32)))
		if pcpclaim.Sniff(bad) == pcpclaim.KindKeyAttestation {
			ht.Assume(false)
		}
		if _, err := pcpclaim.ParseKeyAttestation(bad); !errors.Is(err, pcpclaim.ErrMalformed) {
			ht.Fatalf("wrong magic accepted: %v", err)
		}
		// Header size smaller than the struct or beyond the blob.
		bad = bytes.Clone(blob)
		small := hegel.Draw(ht, hegel.Integers[uint32](0, pcpclaim.KeyHeaderSize-1))
		binary.LittleEndian.PutUint32(bad[8:], small)
		if _, err := pcpclaim.ParseKeyAttestation(bad); !errors.Is(err, pcpclaim.ErrMalformed) {
			ht.Fatalf("header size %d accepted: %v", small, err)
		}
		bad = bytes.Clone(blob)
		binary.LittleEndian.PutUint32(bad[8:], uint32(len(blob)+1))
		if _, err := pcpclaim.ParseKeyAttestation(bad); !errors.Is(err, pcpclaim.ErrMalformed) {
			ht.Fatalf("header size past the end accepted: %v", err)
		}
		// A section size that overflows the blob.
		bad = bytes.Clone(blob)
		binary.LittleEndian.PutUint32(bad[12:], math.MaxUint32)
		if _, err := pcpclaim.ParseKeyAttestation(bad); !errors.Is(err, pcpclaim.ErrMalformed) {
			ht.Fatalf("oversized section accepted: %v", err)
		}
	}, hegel.SuppressHealthCheck(hegel.FilterTooMuch))
}

// TPM helpers.

func TestStripSizePrefix(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		payload := hegel.Draw(ht, hegel.Binary(0, 300))
		prefixed := binary.BigEndian.AppendUint16(nil, uint16(len(payload)))
		prefixed = append(prefixed, payload...)
		inner, ok := pcpclaim.StripSizePrefix(prefixed)
		if !ok || !bytes.Equal(inner, payload) {
			ht.Fatalf("strip(prefixed) = %v, %d bytes", ok, len(inner))
		}
		// Any other prefix value is not a TPM2B of this payload.
		wrong := hegel.Draw(ht, hegel.Integers[uint16](0, math.MaxUint16))
		ht.Assume(int(wrong) != len(payload))
		binary.BigEndian.PutUint16(prefixed, wrong)
		if _, ok := pcpclaim.StripSizePrefix(prefixed); ok {
			ht.Fatalf("size %d accepted for a %d-byte payload", wrong, len(payload))
		}
	})
}

func TestAttestType(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		typ := hegel.Draw(ht, hegel.SampledFrom([]uint16{pcpclaim.TPMSTAttestCertify, pcpclaim.TPMSTAttestQuote}))
		body := hegel.Draw(ht, hegel.Binary(0, 64))
		attest := binary.BigEndian.AppendUint32(nil, pcpclaim.TPMGeneratedValue)
		attest = binary.BigEndian.AppendUint16(attest, typ)
		attest = append(attest, body...)
		got, ok := pcpclaim.AttestType(attest)
		if !ok || got != typ {
			ht.Fatalf("AttestType(bare) = %#x, %v", got, ok)
		}
		prefixed := binary.BigEndian.AppendUint16(nil, uint16(len(attest)))
		prefixed = append(prefixed, attest...)
		got, ok = pcpclaim.AttestType(prefixed)
		if !ok || got != typ {
			ht.Fatalf("AttestType(TPM2B) = %#x, %v", got, ok)
		}
		// Without the magic there is no attestation structure.
		binary.BigEndian.PutUint32(attest, hegel.Draw(ht, hegel.Integers[uint32](0, pcpclaim.TPMGeneratedValue-1)))
		if _, ok := pcpclaim.AttestType(attest); ok {
			ht.Fatal("AttestType accepted a wrong magic")
		}
	})
}

func TestSignatureRoundTripAndDER(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		in := hegel.Draw(ht, genSignature())
		wire := in.Encode()
		out, err := pcpclaim.ParseSignature(wire)
		if err != nil {
			ht.Fatalf("parse: %v", err)
		}
		if !sigEqual(in, out) {
			ht.Fatalf("round trip mismatch:\n in=%+v\nout=%+v", in, out)
		}
		if !bytes.Equal(out.Encode(), wire) {
			ht.Fatal("re-encoding differs")
		}
		// Trailing bytes are a different structure, not a signature.
		if _, terr := pcpclaim.ParseSignature(append(wire, 0)); !errors.Is(terr, pcpclaim.ErrMalformed) {
			ht.Fatalf("trailing byte accepted: %v", terr)
		}

		der, err := out.DER()
		switch out.Alg {
		case pcpclaim.AlgECDSA:
			want, merr := asn1.Marshal(struct{ R, S *big.Int }{
				new(big.Int).SetBytes(in.R), new(big.Int).SetBytes(in.S),
			})
			if merr != nil || err != nil || !bytes.Equal(der, want) {
				ht.Fatalf("ECDSA DER mismatch: %v %v", err, merr)
			}
		case pcpclaim.AlgRSASSA:
			if err != nil || !bytes.Equal(der, in.Sig) {
				ht.Fatalf("RSASSA DER must be the raw signature: %v", err)
			}
		default:
			if !errors.Is(err, pcpclaim.ErrMalformed) {
				ht.Fatalf("RSAPSS must be rejected, got %v", err)
			}
		}
	})
}

func TestSignatureRejectsUnknownAlg(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		alg := hegel.Draw(ht, hegel.Integers[uint16](0, math.MaxUint16))
		ht.Assume(alg != pcpclaim.AlgECDSA && alg != pcpclaim.AlgRSASSA && alg != pcpclaim.AlgRSAPSS)
		wire := binary.BigEndian.AppendUint16(nil, alg)
		wire = append(wire, hegel.Draw(ht, hegel.Binary(2, 40))...)
		if _, err := pcpclaim.ParseSignature(wire); !errors.Is(err, pcpclaim.ErrMalformed) {
			ht.Fatalf("alg %#x accepted: %v", alg, err)
		}
	})
}

func TestIdentityBindingRoundTrip(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		in := hegel.Draw(ht, genIdentityBinding())
		wire := in.Encode()
		out, err := pcpclaim.ParseIdentityBinding(wire)
		if err != nil {
			ht.Fatalf("parse: %v", err)
		}
		if !bindingEqual(in, out) {
			ht.Fatalf("round trip mismatch:\n in=%+v\nout=%+v", in, out)
		}
		if !bytes.Equal(out.Encode(), wire) {
			ht.Fatal("re-encoding differs")
		}
		// Cutting into a size-prefixed field is malformed.
		fixed := 3*2 + len(in.Public) + len(in.CreationData) + len(in.Attest)
		cut := hegel.Draw(ht, hegel.Integers(0, fixed-1))
		if _, err := pcpclaim.ParseIdentityBinding(wire[:cut]); !errors.Is(err, pcpclaim.ErrMalformed) {
			ht.Fatalf("prefix of %d/%d bytes parsed: %v", cut, fixed, err)
		}
	})
}

// Fuzz targets: never panic, and whatever parses re-encodes to itself.

func FuzzParseKeyAttestation(f *testing.F) {
	f.Add((&pcpclaim.KeyAttestation{Platform: 2, KeyAttest: []byte{1}, Signature: []byte{2}, KeyBlob: []byte{3}}).Encode())
	f.Add([]byte("KADS"))
	f.Fuzz(func(t *testing.T, blob []byte) {
		k, err := pcpclaim.ParseKeyAttestation(blob)
		if err != nil {
			if !errors.Is(err, pcpclaim.ErrMalformed) {
				t.Fatalf("non-sentinel error: %v", err)
			}
			return
		}
		if !bytes.Equal(k.Encode(), blob) {
			t.Fatal("parse/encode is not the identity")
		}
	})
}

func FuzzParsePlatformAttestation(f *testing.F) {
	f.Add((&pcpclaim.PlatformAttestation{Magic: pcpclaim.PlatformAttestationMagic2, Quote: []byte{1}}).Encode())
	f.Fuzz(func(t *testing.T, blob []byte) {
		p, err := pcpclaim.ParsePlatformAttestation(blob)
		if err != nil {
			if !errors.Is(err, pcpclaim.ErrMalformed) {
				t.Fatalf("non-sentinel error: %v", err)
			}
			return
		}
		if !bytes.Equal(p.Encode(), blob) {
			t.Fatal("parse/encode is not the identity")
		}
	})
}

func FuzzParseSignature(f *testing.F) {
	f.Add(pcpclaim.Signature{Alg: pcpclaim.AlgECDSA, Hash: 0xb, R: []byte{1}, S: []byte{2}}.Encode())
	f.Add(pcpclaim.Signature{Alg: pcpclaim.AlgRSASSA, Hash: 0xb, Sig: []byte{1, 2, 3}}.Encode())
	f.Fuzz(func(t *testing.T, wire []byte) {
		s, err := pcpclaim.ParseSignature(wire)
		if err != nil {
			if !errors.Is(err, pcpclaim.ErrMalformed) {
				t.Fatalf("non-sentinel error: %v", err)
			}
			return
		}
		if !bytes.Equal(s.Encode(), wire) {
			t.Fatal("parse/encode is not the identity")
		}
		_, _ = s.DER()
	})
}

func FuzzParseIdentityBinding(f *testing.F) {
	f.Add((&pcpclaim.IdentityBinding{Public: []byte{1}, Attest: []byte{2}, Signature: []byte{3}}).Encode())
	f.Fuzz(func(t *testing.T, wire []byte) {
		ib, err := pcpclaim.ParseIdentityBinding(wire)
		if err != nil {
			if !errors.Is(err, pcpclaim.ErrMalformed) {
				t.Fatalf("non-sentinel error: %v", err)
			}
			return
		}
		if !bytes.Equal(ib.Encode(), wire) {
			t.Fatal("parse/encode is not the identity")
		}
	})
}
