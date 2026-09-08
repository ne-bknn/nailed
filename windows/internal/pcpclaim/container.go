package pcpclaim

// What NCryptCreateClaim really returns — observed on Windows 11 25H2 (build
// 26200) with a TPM 2.0 on the windows/vm test VM, 2026-09-08; the blobs are
// in testdata/. None of the three claims is a bare TpmAtt.h structure:
//
//   - NCRYPT_CLAIM_SUBJECT_ONLY and NCRYPT_CLAIM_AUTHORITY_ONLY come in a
//     28-byte container, magic 'TSAK' (bytes "KAST"), with three sections:
//     the AIK's identity binding (authority claims), a
//     PCP_KEY_ATTESTATION_BLOB (subject claims) and a third never seen
//     filled.
//   - NCRYPT_CLAIM_PLATFORM — which needs hSubjectKey NULL and hAuthorityKey
//     the AIK — is a 24-byte 'TPLA' header (bytes "ALPT"): the PCR bank's
//     hash algorithm, then the TPMT_SIGNATURE, the TPMS_ATTEST of the quote
//     and every PCR of the bank. No event log.
//   - Inside PCP_KEY_ATTESTATION_BLOB the TPMS_ATTEST has no size prefix,
//     the signature is the bare PKCS#1 v1.5 signature (no TPMT_SIGNATURE;
//     SHA-1, the AIK's scheme) and the key blob is a PCP_20_KEY_BLOB
//     ('MPCP', bytes "PCPM"), the provider's own key file, whose
//     TPM2B_PUBLIC sits right after the header.

import (
	"encoding/binary"
	"fmt"
)

// Magics of the observed envelopes (MSVC multi-character constants,
// little-endian on the wire).
const (
	// ContainerMagic is 'TSAK', the claim container.
	ContainerMagic uint32 = 0x5453414B
	// PlatformClaimMagic is 'TPLA', the platform claim.
	PlatformClaimMagic uint32 = 0x54504C41
	// KeyBlobMagic is 'MPCP' (BCRYPT_PCP_KEY_MAGIC), a PCP_20_KEY_BLOB.
	KeyBlobMagic uint32 = 0x4D504350
)

const (
	containerSectionCount     = 3
	containerVersionOffset    = 1 * wordSize
	containerPlatformOffset   = 2 * wordSize
	containerHeaderSizeOffset = 3 * wordSize
	containerSizesOffset      = 4 * wordSize
	// ContainerHeaderSize is the fixed container header: Magic, Version,
	// Platform, HeaderSize and three section sizes.
	ContainerHeaderSize = containerSizesOffset + containerSectionCount*wordSize

	platformClaimSectionCount = 3
	platformClaimVersionOff   = 1 * wordSize
	platformClaimHashAlgOff   = 2 * wordSize
	platformClaimSizesOffset  = 3 * wordSize
	// PlatformClaimHeaderSize is the fixed platform claim header: Magic,
	// Version, HashAlg and three section sizes. There is no HeaderSize field.
	PlatformClaimHeaderSize = platformClaimSizesOffset + platformClaimSectionCount*wordSize

	keyBlobSectionCount     = 9
	keyBlobHeaderSizeOffset = 1 * wordSize
	keyBlobPCPTypeOffset    = 2 * wordSize
	keyBlobFlagsOffset      = 3 * wordSize
	keyBlobSizesOffset      = 4 * wordSize
	keyBlobPCRAlgOffset     = keyBlobSizesOffset + keyBlobSectionCount*wordSize
	// KeyBlobHeaderSize is the fixed part of PCP_20_KEY_BLOB: 13 DWORDs and
	// the USHORT pcrAlgId. The provider's cbHeader is 56: two bytes of
	// padding follow, kept in HeaderExtra.
	KeyBlobHeaderSize = keyBlobPCRAlgOffset + sizePrefixLen
)

// Container is the 'TSAK' envelope around a subject or authority claim.
// Version has been 1 and Platform PlatformTPM20; HeaderSize has been
// ContainerHeaderSize. Exactly one section is filled per claim type.
type Container struct {
	Version  uint32
	Platform uint32
	// HeaderExtra holds bytes between the fixed header and the sections.
	HeaderExtra []byte
	// IdentityBinding is the AIK's identity binding (authority claims);
	// byte-identical to the PCP_TPM12_IDBINDING property.
	IdentityBinding []byte
	// KeyAttestation is the PCP_KEY_ATTESTATION_BLOB (subject claims).
	KeyAttestation []byte
	// Reserved is the third section, never observed non-empty.
	Reserved []byte
	Trailing []byte
}

// ParseContainer splits a 'TSAK' container into its sections.
func ParseContainer(blob []byte) (*Container, error) {
	if err := checkMagic(blob, ContainerMagic, ContainerHeaderSize, "container"); err != nil {
		return nil, err
	}
	headerSize := binary.LittleEndian.Uint32(blob[containerHeaderSizeOffset:])
	if headerSize < ContainerHeaderSize || uint64(headerSize) > uint64(len(blob)) {
		return nil, fmt.Errorf("%w: container header size %d (fixed %d, blob %d)",
			ErrMalformed, headerSize, ContainerHeaderSize, len(blob))
	}
	sections, trailing, err := readSections(blob, int(headerSize),
		readSizes(blob[containerSizesOffset:], containerSectionCount))
	if err != nil {
		return nil, err
	}
	return &Container{
		Version:         binary.LittleEndian.Uint32(blob[containerVersionOffset:]),
		Platform:        binary.LittleEndian.Uint32(blob[containerPlatformOffset:]),
		HeaderExtra:     blob[ContainerHeaderSize:headerSize],
		IdentityBinding: sections[0],
		KeyAttestation:  sections[1],
		Reserved:        sections[2],
		Trailing:        trailing,
	}, nil
}

// Encode renders the container back into its wire form.
func (c *Container) Encode() []byte {
	sections := [][]byte{c.IdentityBinding, c.KeyAttestation, c.Reserved}
	out := make([]byte, 0, ContainerHeaderSize+len(c.HeaderExtra)+totalLen(sections)+len(c.Trailing))
	out = binary.LittleEndian.AppendUint32(out, ContainerMagic)
	out = binary.LittleEndian.AppendUint32(out, c.Version)
	out = binary.LittleEndian.AppendUint32(out, c.Platform)
	out = binary.LittleEndian.AppendUint32(out, clampUint32(ContainerHeaderSize+len(c.HeaderExtra)))
	out = appendSizes(out, sections)
	out = append(out, c.HeaderExtra...)
	return appendSections(out, sections, c.Trailing)
}

// Unwrap returns the TpmAtt.h-level payload of a claim blob: for a container
// the key attestation blob (subject claim) or, failing that, the identity
// binding (authority claim); for any other blob, the blob itself. The
// container is returned alongside when there was one.
func Unwrap(blob []byte) ([]byte, *Container, error) {
	if Sniff(blob) != KindContainer {
		return blob, nil, nil
	}
	c, err := ParseContainer(blob)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case len(c.KeyAttestation) > 0:
		return c.KeyAttestation, c, nil
	case len(c.IdentityBinding) > 0:
		return c.IdentityBinding, c, nil
	default:
		return c.Reserved, c, nil
	}
}

// PlatformClaim is the 'TPLA' result of NCryptCreateClaim(NULL, hAIK,
// NCRYPT_CLAIM_PLATFORM): a TPM2_Quote of the PCRs selected by the mask,
// signed by the AIK, plus the full PCR bank the quote was taken from.
type PlatformClaim struct {
	// Version has been 0.
	Version uint32
	// HashAlg is the TPM_ALG_ID of the quoted PCR bank (AlgSHA256 observed),
	// stored as the DWORD it is on the wire.
	HashAlg uint32
	// Signature is the TPMT_SIGNATURE by the AIK over Quote.
	Signature []byte
	// Quote is the TPMS_ATTEST (TPM_ST_ATTEST_QUOTE), no size prefix.
	Quote []byte
	// PCRValues is every PCR of the bank, back to back (24 digests).
	PCRValues []byte
	Trailing  []byte
}

// ParsePlatformClaim splits a 'TPLA' blob into its sections.
func ParsePlatformClaim(blob []byte) (*PlatformClaim, error) {
	if err := checkMagic(blob, PlatformClaimMagic, PlatformClaimHeaderSize, "platform claim"); err != nil {
		return nil, err
	}
	sections, trailing, err := readSections(blob, PlatformClaimHeaderSize,
		readSizes(blob[platformClaimSizesOffset:], platformClaimSectionCount))
	if err != nil {
		return nil, err
	}
	return &PlatformClaim{
		Version:   binary.LittleEndian.Uint32(blob[platformClaimVersionOff:]),
		HashAlg:   binary.LittleEndian.Uint32(blob[platformClaimHashAlgOff:]),
		Signature: sections[0],
		Quote:     sections[1],
		PCRValues: sections[2],
		Trailing:  trailing,
	}, nil
}

// Encode renders the claim back into its wire form.
func (p *PlatformClaim) Encode() []byte {
	sections := [][]byte{p.Signature, p.Quote, p.PCRValues}
	out := make([]byte, 0, PlatformClaimHeaderSize+totalLen(sections)+len(p.Trailing))
	out = binary.LittleEndian.AppendUint32(out, PlatformClaimMagic)
	out = binary.LittleEndian.AppendUint32(out, p.Version)
	out = binary.LittleEndian.AppendUint32(out, p.HashAlg)
	out = appendSizes(out, sections)
	return appendSections(out, sections, p.Trailing)
}

// PCRs splits PCRValues into the bank's digests (HashAlg-sized), PCR 0
// first.
func (p *PlatformClaim) PCRs() ([][]byte, error) {
	if p.HashAlg > uint64Max16 {
		return nil, fmt.Errorf("%w: PCR bank hash %#x", ErrMalformed, p.HashAlg)
	}
	h, err := HashFor(uint16(p.HashAlg))
	if err != nil {
		return nil, err
	}
	size := h.Size()
	if len(p.PCRValues)%size != 0 {
		return nil, fmt.Errorf("%w: %d PCR bytes is not a multiple of %d", ErrMalformed, len(p.PCRValues), size)
	}
	pcrs := make([][]byte, 0, len(p.PCRValues)/size)
	for off := 0; off < len(p.PCRValues); off += size {
		pcrs = append(pcrs, p.PCRValues[off:off+size])
	}
	return pcrs, nil
}

// KeyBlob is a PCP_20_KEY_BLOB, the Platform Crypto Provider's key file
// format, as found in the KeyBlob section of a key attestation. Only Public
// matters here (the attested key's TPM2B_PUBLIC); the other sections are
// carried through untouched.
type KeyBlob struct {
	PCPType uint32
	Flags   uint32
	// PCRAlgID is the USHORT after the section sizes (0 observed).
	PCRAlgID uint16
	// HeaderExtra holds bytes between the fixed header and the sections:
	// the provider's two padding bytes.
	HeaderExtra      []byte
	Public           []byte
	Private          []byte
	MigrationPublic  []byte
	MigrationPrivate []byte
	PolicyDigestList []byte
	PCRBinding       []byte
	PCRDigest        []byte
	EncryptedSecret  []byte
	TPM12HostageBlob []byte
	Trailing         []byte
}

// ParseKeyBlob splits a PCP_20_KEY_BLOB into its sections.
func ParseKeyBlob(blob []byte) (*KeyBlob, error) {
	if err := checkMagic(blob, KeyBlobMagic, KeyBlobHeaderSize, "key blob"); err != nil {
		return nil, err
	}
	headerSize := binary.LittleEndian.Uint32(blob[keyBlobHeaderSizeOffset:])
	if headerSize < KeyBlobHeaderSize || uint64(headerSize) > uint64(len(blob)) {
		return nil, fmt.Errorf("%w: key blob header size %d (fixed %d, blob %d)",
			ErrMalformed, headerSize, KeyBlobHeaderSize, len(blob))
	}
	s, trailing, err := readSections(blob, int(headerSize), readSizes(blob[keyBlobSizesOffset:], keyBlobSectionCount))
	if err != nil {
		return nil, err
	}
	return &KeyBlob{
		PCPType:          binary.LittleEndian.Uint32(blob[keyBlobPCPTypeOffset:]),
		Flags:            binary.LittleEndian.Uint32(blob[keyBlobFlagsOffset:]),
		PCRAlgID:         binary.LittleEndian.Uint16(blob[keyBlobPCRAlgOffset:]),
		HeaderExtra:      blob[KeyBlobHeaderSize:headerSize],
		Public:           s[0],
		Private:          s[1],
		MigrationPublic:  s[2],
		MigrationPrivate: s[3],
		PolicyDigestList: s[4],
		PCRBinding:       s[5],
		PCRDigest:        s[6],
		EncryptedSecret:  s[7],
		TPM12HostageBlob: s[8],
		Trailing:         trailing,
	}, nil
}

// Encode renders the key blob back into its wire form.
func (k *KeyBlob) Encode() []byte {
	sections := [][]byte{
		k.Public, k.Private, k.MigrationPublic, k.MigrationPrivate,
		k.PolicyDigestList, k.PCRBinding, k.PCRDigest, k.EncryptedSecret, k.TPM12HostageBlob,
	}
	out := make([]byte, 0, KeyBlobHeaderSize+len(k.HeaderExtra)+totalLen(sections)+len(k.Trailing))
	out = binary.LittleEndian.AppendUint32(out, KeyBlobMagic)
	out = binary.LittleEndian.AppendUint32(out, clampUint32(KeyBlobHeaderSize+len(k.HeaderExtra)))
	out = binary.LittleEndian.AppendUint32(out, k.PCPType)
	out = binary.LittleEndian.AppendUint32(out, k.Flags)
	out = appendSizes(out, sections)
	out = binary.LittleEndian.AppendUint16(out, k.PCRAlgID)
	out = append(out, k.HeaderExtra...)
	return appendSections(out, sections, k.Trailing)
}

// PublicArea returns the attested key's TPMT_PUBLIC: Public without its
// TPM2B size prefix, which must span the whole section.
func (k *KeyBlob) PublicArea() ([]byte, error) {
	inner, prefixed := StripSizePrefix(k.Public)
	if !prefixed {
		return nil, fmt.Errorf("%w: key blob public section is not one TPM2B_PUBLIC", ErrMalformed)
	}
	return inner, nil
}

// Shared low-level pieces of the three envelopes.

const uint64Max16 = 0xFFFF

func checkMagic(blob []byte, magic uint32, fixed int, what string) error {
	if len(blob) < fixed {
		return fmt.Errorf("%w: %d bytes, %s header needs %d", ErrMalformed, len(blob), what, fixed)
	}
	if m := binary.LittleEndian.Uint32(blob[magicOffset:]); m != magic {
		return fmt.Errorf("%w: magic %#x, %s expects %#x", ErrMalformed, m, what, magic)
	}
	return nil
}

func readSizes(b []byte, n int) []uint32 {
	sizes := make([]uint32, n)
	for i := range sizes {
		sizes[i] = binary.LittleEndian.Uint32(b[i*wordSize:])
	}
	return sizes
}

// readSections slices len(sizes) back-to-back sections starting at off and
// returns them with whatever follows. Sections alias blob.
func readSections(blob []byte, off int, sizes []uint32) ([][]byte, []byte, error) {
	var total uint64
	for _, s := range sizes {
		total += uint64(s)
	}
	if available := uint64(len(blob) - off); total > available {
		return nil, nil, fmt.Errorf("%w: sections need %d bytes, %d available", ErrMalformed, total, available)
	}
	sections := make([][]byte, len(sizes))
	for i, size := range sizes {
		sections[i] = blob[off : off+int(size)]
		off += int(size)
	}
	return sections, blob[off:], nil
}

func appendSizes(out []byte, sections [][]byte) []byte {
	for _, s := range sections {
		out = binary.LittleEndian.AppendUint32(out, clampUint32(len(s)))
	}
	return out
}

func appendSections(out []byte, sections [][]byte, trailing []byte) []byte {
	for _, s := range sections {
		out = append(out, s...)
	}
	return append(out, trailing...)
}

func totalLen(sections [][]byte) int {
	n := 0
	for _, s := range sections {
		n += len(s)
	}
	return n
}
