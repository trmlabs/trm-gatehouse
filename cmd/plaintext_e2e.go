//go:build e2e

package cmd

import (
	"log/slog"

	"github.com/trmlabs/trm-gatehouse/internal/httpcatalog"
)

// testPlaintextDatabases honours GATEHOUSE_CATALOG_PLAINTEXT_DATABASES in the e2e build only, for the TLS-less Kind fixture.
func testPlaintextDatabases(getenv func(string) string, logger *slog.Logger) {
	if v := getenv("GATEHOUSE_CATALOG_PLAINTEXT_DATABASES"); v == "1" || v == "true" {
		httpcatalog.AllowPlaintextDatabases()
		logger.Warn("broker catalog: e2e build; plaintext database entries for cluster Services allowed")
	}
}
