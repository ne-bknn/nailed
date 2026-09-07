package port

import (
	"context"
	"time"

	"github.com/ne-bknn/nailed/ra/internal/domain"
)

// DeviceRepo is the device registry (PLAN.md §6). Devices are keyed by their
// hardware-module serial; ids stay stable across re-registration.
type DeviceRepo interface {
	// Upsert inserts the device or, when one exists with the same Serial,
	// updates its owner, platform, format and key material in place. A
	// change of owner resets the proofing state (docs/ATTESTATION.md §3:
	// re-registering the same AK for the same subject is idempotent). The
	// stored row — persisted id, timestamps, proofing state — is returned.
	Upsert(ctx context.Context, d domain.Device) (domain.Device, error)
	// Get returns the device by id.
	Get(ctx context.Context, id string) (domain.Device, error)
	// GetBySerial returns the device registered under the hardware-module
	// serial.
	GetBySerial(ctx context.Context, serial string) (domain.Device, error)
}

// TPMRegistrationRepo stores pending credential activations
// (docs/ATTESTATION.md §3). Single-use is enforced atomically at Activate.
type TPMRegistrationRepo interface {
	// Create stores a fresh registration; ID must be unique.
	Create(ctx context.Context, r domain.TPMRegistration) error
	// Get returns the registration without changing it.
	Get(ctx context.Context, id string) (domain.TPMRegistration, error)
	// Activate atomically marks the registration activated at the given
	// time; false if it was already activated or has expired.
	// (UPDATE ... WHERE activated_at IS NULL AND expires_at > $at.)
	Activate(ctx context.Context, id string, at time.Time) (bool, error)
}
