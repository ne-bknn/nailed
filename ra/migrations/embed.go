// Package migrations embeds the RA's SQL schema migrations. The runner in
// adapter/postgres applies them in filename (version) order.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
