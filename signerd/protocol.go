// Package signerd implements the PostgreSQL-backed signer.
package signerd

import shared "gitcode.cdek.tech/security/network/openvpn/svcservice/signerclient"

type Request = shared.Request
type Result = shared.Result
type RevokeRequest = shared.RevokeRequest
type RevocationResult = shared.RevocationResult
type Renewal = shared.Renewal
type Client = shared.Client

const ManagementService = shared.ManagementService

// ManagementHuman is the control-authorized human CLI profile.
const ManagementHuman = shared.ManagementHuman

const VPNClient = shared.VPNClient
const VPNServer = shared.VPNServer

var ErrInvalid = shared.ErrInvalid
var ErrConflict = shared.ErrConflict
var ErrForbidden = shared.ErrForbidden
var ErrNotFound = shared.ErrNotFound
var NewClient = shared.NewClient
var RenewService = shared.RenewService
var Trust = shared.Trust
var ServiceCertificate = shared.ServiceCertificate
