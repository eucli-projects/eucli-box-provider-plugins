package main

import (
	"fmt"
	"os"

	"eucli-box-provider-plugins/provider-plugins/opencode-zen-free/internal/datamigration"
	"eucli-box-provider-plugins/provider-plugins/opencode-zen-free/internal/protocol"
	"eucli-box-provider-plugins/provider-plugins/opencode-zen-free/internal/zen"
)

const (
	pluginID    = "opencode-zen-free"
	dataVersion = "1.0.0"
)

func main() {
	if datamigration.IsMode(os.Args[1:]) {
		os.Exit(datamigration.Run(os.Args[1:], dataVersion, os.Stdout))
	}
	driver := zen.NewDriver(zen.Options{
		BaseURL:    os.Getenv("OPENCODE_ZEN_BASE_URL"),
		CatalogURL: os.Getenv("OPENCODE_ZEN_CATALOG_URL"),
		DocsURL:    os.Getenv("OPENCODE_ZEN_DOCS_URL"),
	})
	if err := protocol.Serve(protocol.ServeOptions{
		PluginID:  pluginID,
		Protocols: []string{"openai", "anthropic_latest"},
		Driver:    driver,
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
