// Package migrations embeds the RA's SQL schema migrations. The runner in
// adapter/postgres applies them in filename (version) order.
package migrations

import "embed"

// FS holds the NNNN_description.sql files; postgres.Migrate walks it, so a
// migration ships by being added here.
//
//go:embed *.sql
var FS embed.FS
