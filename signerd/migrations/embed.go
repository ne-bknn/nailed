// Package migrations owns the signer's fresh PostgreSQL schema. Signing keys
// are provisioned separately; no other service may query or mutate these tables.
package migrations

import "embed"

// FS is consumed by the signer migration runner implemented with its service.
//
//go:embed *.sql
var FS embed.FS
