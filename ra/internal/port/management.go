package port

import (
	"context"

	"github.com/ne-bknn/nailed/ra/internal/domain"
)

// ManagementDevice is the central assignment for an attested RA device.
type ManagementDevice struct {
	ID           string `json:"device_id"`
	PersonID     string `json:"person_id"`
	RAID         string `json:"ra_id"`
	RADeviceID   string `json:"ra_device_id"`
	CN           string `json:"certificate_cn"`
	VPNIP        string `json:"vpn_ip"`
	Enabled      bool   `json:"enabled"`
	OwnerEnabled bool   `json:"owner_enabled"`
	Ready        bool   `json:"ready"`
}

// Management registers verified identity facts and publishes certificate state.
type Management interface {
	UpdateProfile(context.Context, domain.Identity) error
	Register(context.Context, domain.Device) (ManagementDevice, error)
	Publish(context.Context, domain.Certificate) error
}

// ManagementRepo stores stable assignments and durable publication progress.
type ManagementRepo interface {
	BindDevice(context.Context, domain.Device, ManagementDevice) error
	Pending(context.Context) ([]domain.Certificate, error)
	MarkSynced(context.Context, string, domain.CertStatus) error
}
