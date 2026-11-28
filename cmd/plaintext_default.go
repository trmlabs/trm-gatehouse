//go:build !e2e

package cmd

import "log/slog"

// testPlaintextDatabases does nothing in production: GATEHOUSE_CATALOG_PLAINTEXT_DATABASES is reported and ignored.
func testPlaintextDatabases(getenv func(string) string, logger *slog.Logger) {
	if getenv("GATEHOUSE_CATALOG_PLAINTEXT_DATABASES") != "" {
		logger.Error("broker catalog: GATEHOUSE_CATALOG_PLAINTEXT_DATABASES is ignored; this binary is not an e2e build")
	}
}
