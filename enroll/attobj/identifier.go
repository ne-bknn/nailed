package attobj

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// hwType OIDs under the nailed private arc (docs/ATTESTATION.md §2).
const (
	OIDArc       = "1.3.6.1.4.1.64266.2"
	OIDTPM       = OIDArc + ".1"
	OIDAppAttest = OIDArc + ".2"
)

// HardwareModule is a parsed hardware-module identifier value (draft §4.1):
// a serial that never contains "/" and an optional dotted-decimal hwType.
type HardwareModule struct {
	Serial string
	HWType string
}

// ErrInvalidIdentifier wraps every hardware-module grammar violation; the RA
// maps it to the ACME malformed problem.
var ErrInvalidIdentifier = errors.New("attobj: invalid hardware-module identifier")

// hwTypeRE is the draft's hw-type-value ABNF: arcs 0 and 1 take a second
// component of 0..39, arc 2 any component; further components are
// canonical decimals without leading zeros.
var hwTypeRE = regexp.MustCompile(`^(?:[01]\.(?:[1-3]?[0-9])|2\.(?:0|[1-9][0-9]*))(?:\.(?:0|[1-9][0-9]*))*$`)

// String formats the identifier value: serial, then "/" hwType when set.
func (h HardwareModule) String() string {
	if h.HWType == "" {
		return h.Serial
	}
	return h.Serial + "/" + h.HWType
}

// Validate checks the ABNF of the components.
func (h HardwareModule) Validate() error {
	if h.Serial == "" {
		return fmt.Errorf("%w: empty serial", ErrInvalidIdentifier)
	}
	if !utf8.ValidString(h.Serial) {
		return fmt.Errorf("%w: serial is not valid UTF-8", ErrInvalidIdentifier)
	}
	if strings.ContainsRune(h.Serial, '/') {
		return fmt.Errorf("%w: serial contains '/'", ErrInvalidIdentifier)
	}
	if h.HWType != "" && !hwTypeRE.MatchString(h.HWType) {
		return fmt.Errorf("%w: hwType %q is not a dotted-decimal OID", ErrInvalidIdentifier, h.HWType)
	}
	return nil
}

// ParseHardwareModule parses and validates an order identifier value.
func ParseHardwareModule(value string) (HardwareModule, error) {
	var h HardwareModule
	if i := strings.IndexByte(value, '/'); i >= 0 {
		h.Serial, h.HWType = value[:i], value[i+1:]
		if h.HWType == "" {
			return HardwareModule{}, fmt.Errorf("%w: empty hwType after '/'", ErrInvalidIdentifier)
		}
	} else {
		h.Serial = value
	}
	if err := h.Validate(); err != nil {
		return HardwareModule{}, err
	}
	return h, nil
}

// TPMSerial is the hwSerialNum for a TPM device: lowercase hex of the
// SHA-256 of the AK's TPMT_PUBLIC (no size prefix).
func TPMSerial(akPubArea []byte) string {
	return hex.EncodeToString(sha256Sum(akPubArea))
}

// AppleSerial is the hwSerialNum for an App Attest device: lowercase hex of
// the key identifier (see AppleKeyID).
func AppleSerial(keyID []byte) string {
	return hex.EncodeToString(keyID)
}

// TPMIdentifier is the full identifier value for a TPM AK.
func TPMIdentifier(akPubArea []byte) HardwareModule {
	return HardwareModule{Serial: TPMSerial(akPubArea), HWType: OIDTPM}
}

// AppleIdentifier is the full identifier value for an App Attest key.
func AppleIdentifier(keyID []byte) HardwareModule {
	return HardwareModule{Serial: AppleSerial(keyID), HWType: OIDAppAttest}
}

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}
