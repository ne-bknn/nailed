// Package pcpclaim parses the attestation blobs the Microsoft Platform Crypto
// Provider returns from NCryptCreateClaim, and re-encodes the TPM 2.0
// structures inside them into the WebAuthn "tpm" statement fields of
// docs/ATTESTATION.md §1.1. It is the Phase 4 attestation spike: pure Go,
// no build tag, property-tested against its own encoder, and fuzzed, and
// pinned to real blobs from the Windows test VM (testdata/).
//
// The only public description of the blob layout is TpmAtt.h in Microsoft's
// PCPTool sources (github.com/microsoft/TSS.MSR, PCPTool.v11/inc):
//
//	typedef struct _PCP_KEY_ATTESTATION_BLOB {        // NCRYPT_CLAIM_SUBJECT_ONLY
//	    ULONG Magic;        // PCP_KEY_ATTESTATION_MAGIC 'SDAK'
//	    ULONG Platform;     // PCPTYPE_TPM12 (1) | PCPTYPE_TPM20 (2)
//	    ULONG HeaderSize;   // sizeof(PCP_KEY_ATTESTATION_BLOB)
//	    ULONG cbKeyAttest;  // TPM 2.0: TPMS_ATTEST from TPM2_Certify (size prefix: verify on hardware)
//	    ULONG cbSignature;  // TPM 2.0: TPMT_SIGNATURE by the AIK
//	    ULONG cbKeyBlob;    // TPM 2.0: public area of the attested key (TPM2B_PUBLIC expected)
//	} PCP_KEY_ATTESTATION_BLOB;
//
//	typedef struct _PCP_PLATFORM_ATTESTATION_BLOB {   // NCRYPT_CLAIM_PLATFORM
//	    ULONG Magic;        // PCP_PLATFORM_ATTESTATION_MAGIC 'SDAP' or '2DAP'
//	    ULONG Platform;
//	    ULONG HeaderSize;
//	    ULONG cbPcrValues;  // PCR digests selected by the PCR mask
//	    ULONG cbQuote;      // TPM 2.0: TPMS_ATTEST from TPM2_Quote
//	    ULONG cbSignature;  // TPMT_SIGNATURE by the AIK
//	    ULONG cbLog;        // TCG event log
//	} PCP_PLATFORM_ATTESTATION_BLOB;
//
// All header fields are little-endian; the sections follow the header
// back to back, each cb* giving its length.
//
// On Windows 11 the provider wraps these in envelopes of its own and uses a
// different layout for platform claims: container.go documents what was
// observed and parses it; attest.go decodes the TPM 2.0 structures inside
// (TPMS_ATTEST, TPMT_PUBLIC) and verifies the AIK's signatures.
package pcpclaim

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// Blob magics as MSVC multi-character constants ('SDAK' == 0x5344414B). The
// header is little-endian, so a key attestation blob starts with the bytes
// "KADS" and a platform attestation blob with "PADS" or "PAD2".
const (
	KeyAttestationMagic       uint32 = 0x5344414B // PCP_KEY_ATTESTATION_MAGIC
	PlatformAttestationMagic  uint32 = 0x53444150 // PCP_PLATFORM_ATTESTATION_MAGIC
	PlatformAttestationMagic2 uint32 = 0x32444150 // PCP_PLATFORM_ATTESTATION_MAGIC2
)

// Platform values.
const (
	PlatformTPM12 uint32 = 1 // PCPTYPE_TPM12
	PlatformTPM20 uint32 = 2 // PCPTYPE_TPM20
)

const (
	wordSize            = 4
	commonHeaderWords   = 3 // Magic, Platform, HeaderSize
	keySectionCount     = 3 // cbKeyAttest, cbSignature, cbKeyBlob
	platformSectionCnt  = 4 // cbPcrValues, cbQuote, cbSignature, cbLog
	magicOffset         = 0
	platformOffset      = 1 * wordSize
	headerSizeOffset    = 2 * wordSize
	sectionSizesOffset  = commonHeaderWords * wordSize
	maxSectionSizeBytes = math.MaxUint32
)

// Fixed header sizes (sizeof of the C structs above).
const (
	KeyHeaderSize      = (commonHeaderWords + keySectionCount) * wordSize
	PlatformHeaderSize = (commonHeaderWords + platformSectionCnt) * wordSize
)

// ErrMalformed wraps every parsing failure.
var ErrMalformed = errors.New("pcpclaim: malformed blob")

// Kind identifies a blob by its magic.
type Kind int

// Blob kinds.
const (
	KindUnknown Kind = iota
	KindKeyAttestation
	KindPlatformAttestation
	// KindContainer is the 'TSAK' envelope of subject and authority claims
	// (container.go).
	KindContainer
	// KindPlatformClaim is the 'TPLA' platform claim (container.go).
	KindPlatformClaim
	// KindKeyBlob is a PCP_20_KEY_BLOB (container.go).
	KindKeyBlob
)

// String names the kind.
func (k Kind) String() string {
	switch k {
	case KindKeyAttestation:
		return "key-attestation"
	case KindPlatformAttestation:
		return "platform-attestation"
	case KindContainer:
		return "claim-container"
	case KindPlatformClaim:
		return "platform-claim"
	case KindKeyBlob:
		return "pcp-key-blob"
	default:
		return "unknown"
	}
}

// Sniff reports the kind of blob from its magic, without validating the rest.
func Sniff(blob []byte) Kind {
	if len(blob) < wordSize {
		return KindUnknown
	}
	switch binary.LittleEndian.Uint32(blob[magicOffset:]) {
	case KeyAttestationMagic:
		return KindKeyAttestation
	case PlatformAttestationMagic, PlatformAttestationMagic2:
		return KindPlatformAttestation
	case ContainerMagic:
		return KindContainer
	case PlatformClaimMagic:
		return KindPlatformClaim
	case KeyBlobMagic:
		return KindKeyBlob
	default:
		return KindUnknown
	}
}

// KeyAttestation is a parsed PCP_KEY_ATTESTATION_BLOB: the result of
// NCryptCreateClaim(hKey, hAIK, NCRYPT_CLAIM_SUBJECT_ONLY, …), i.e. the
// TPM2_Certify of a key by the AIK — the raw material of the docs §1.1
// statement (certInfo = KeyAttest, sig = Signature re-encoded, pubArea =
// KeyBlob without its size prefix).
type KeyAttestation struct {
	Platform uint32
	// HeaderExtra holds the bytes between the fixed header and the first
	// section when HeaderSize exceeds KeyHeaderSize; kept for round trips.
	HeaderExtra []byte
	KeyAttest   []byte
	Signature   []byte
	KeyBlob     []byte
	// Trailing holds any bytes after the last section.
	Trailing []byte
}

// PlatformAttestation is a parsed PCP_PLATFORM_ATTESTATION_BLOB: the result
// of NCryptCreateClaim(hAIK, NULL, NCRYPT_CLAIM_PLATFORM, …), a PCR quote
// with its event log. Not used by the enrollment contract, but it is what
// the attest-claim debug command dumps by default.
type PlatformAttestation struct {
	// Magic is PlatformAttestationMagic or PlatformAttestationMagic2.
	Magic       uint32
	Platform    uint32
	HeaderExtra []byte
	PCRValues   []byte
	Quote       []byte
	Signature   []byte
	Log         []byte
	Trailing    []byte
}

// ParseKeyAttestation splits a key attestation blob into its sections.
func ParseKeyAttestation(blob []byte) (*KeyAttestation, error) {
	l, err := split(blob, []uint32{KeyAttestationMagic}, keySectionCount)
	if err != nil {
		return nil, err
	}
	return &KeyAttestation{
		Platform:    l.platform,
		HeaderExtra: l.headerExtra,
		KeyAttest:   l.sections[0],
		Signature:   l.sections[1],
		KeyBlob:     l.sections[2],
		Trailing:    l.trailing,
	}, nil
}

// Encode renders the blob back into its wire form.
func (k *KeyAttestation) Encode() []byte {
	return encode(KeyAttestationMagic, k.Platform, k.HeaderExtra,
		[][]byte{k.KeyAttest, k.Signature, k.KeyBlob}, k.Trailing)
}

// ParsePlatformAttestation splits a platform attestation blob into its
// sections.
func ParsePlatformAttestation(blob []byte) (*PlatformAttestation, error) {
	l, err := split(blob, []uint32{PlatformAttestationMagic, PlatformAttestationMagic2}, platformSectionCnt)
	if err != nil {
		return nil, err
	}
	return &PlatformAttestation{
		Magic:       l.magic,
		Platform:    l.platform,
		HeaderExtra: l.headerExtra,
		PCRValues:   l.sections[0],
		Quote:       l.sections[1],
		Signature:   l.sections[2],
		Log:         l.sections[3],
		Trailing:    l.trailing,
	}, nil
}

// Encode renders the blob back into its wire form. An unknown Magic is
// replaced by PlatformAttestationMagic.
func (p *PlatformAttestation) Encode() []byte {
	magic := p.Magic
	if magic != PlatformAttestationMagic && magic != PlatformAttestationMagic2 {
		magic = PlatformAttestationMagic
	}
	return encode(magic, p.Platform, p.HeaderExtra,
		[][]byte{p.PCRValues, p.Quote, p.Signature, p.Log}, p.Trailing)
}

// layout is the generic shape shared by both blobs.
type layout struct {
	magic       uint32
	platform    uint32
	headerExtra []byte
	sections    [][]byte
	trailing    []byte
}

// split validates the header and slices the sections. Sections alias blob.
func split(blob []byte, magics []uint32, n int) (layout, error) {
	fixed := (commonHeaderWords + n) * wordSize
	if len(blob) < fixed {
		return layout{}, fmt.Errorf("%w: %d bytes, header needs %d", ErrMalformed, len(blob), fixed)
	}
	l := layout{
		magic:    binary.LittleEndian.Uint32(blob[magicOffset:]),
		platform: binary.LittleEndian.Uint32(blob[platformOffset:]),
	}
	if !contains(magics, l.magic) {
		return layout{}, fmt.Errorf("%w: magic %#x", ErrMalformed, l.magic)
	}
	headerSize := binary.LittleEndian.Uint32(blob[headerSizeOffset:])
	if uint64(headerSize) < uint64(fixed) || uint64(headerSize) > uint64(len(blob)) {
		return layout{}, fmt.Errorf("%w: header size %d (fixed %d, blob %d)",
			ErrMalformed, headerSize, fixed, len(blob))
	}
	l.headerExtra = blob[fixed:headerSize]

	var total uint64
	sizes := make([]uint32, n)
	for i := range sizes {
		sizes[i] = binary.LittleEndian.Uint32(blob[sectionSizesOffset+i*wordSize:])
		total += uint64(sizes[i])
	}
	if available := uint64(len(blob)) - uint64(headerSize); total > available {
		return layout{}, fmt.Errorf("%w: sections need %d bytes, %d available", ErrMalformed, total, available)
	}
	off := int(headerSize)
	l.sections = make([][]byte, n)
	for i, size := range sizes {
		l.sections[i] = blob[off : off+int(size)]
		off += int(size)
	}
	l.trailing = blob[off:]
	return l, nil
}

// encode renders a header with the given sections. Section lengths beyond
// uint32 cannot occur for blobs read from the provider; they are clamped so
// that Encode never panics.
func encode(magic, platform uint32, headerExtra []byte, sections [][]byte, trailing []byte) []byte {
	fixed := (commonHeaderWords + len(sections)) * wordSize
	size := fixed + len(headerExtra) + len(trailing)
	for _, s := range sections {
		size += len(s)
	}
	out := make([]byte, 0, size)
	out = binary.LittleEndian.AppendUint32(out, magic)
	out = binary.LittleEndian.AppendUint32(out, platform)
	out = binary.LittleEndian.AppendUint32(out, clampUint32(fixed+len(headerExtra)))
	for _, s := range sections {
		out = binary.LittleEndian.AppendUint32(out, clampUint32(len(s)))
	}
	out = append(out, headerExtra...)
	for _, s := range sections {
		out = append(out, s...)
	}
	return append(out, trailing...)
}

func clampUint32(n int) uint32 {
	if n < 0 {
		return 0
	}
	if uint64(n) > maxSectionSizeBytes {
		return math.MaxUint32
	}
	return uint32(n)
}

func contains(set []uint32, v uint32) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}
