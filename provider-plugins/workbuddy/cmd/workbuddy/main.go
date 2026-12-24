package main

import (
	"fmt"
	"os"

	"eucli-box-provider-plugins/provider-plugins/workbuddy/internal/datamigration"
	"eucli-box-provider-plugins/provider-plugins/workbuddy/internal/protocol"
	"eucli-box-provider-plugins/provider-plugins/workbuddy/internal/workbuddy"
)

const (
	pluginID    = "workbuddy"
	dataVersion = "1.0.0"
)

func main() {
	if datamigration.IsMode(os.Args[1:]) {
		os.Exit(datamigration.Run(os.Args[1:], dataVersion, os.Stdout))
	}
	driver := workbuddy.NewDriver(workbuddy.Options{
		ChinaEndpoint:        os.Getenv("WORKBUDDY_CHINA_ENDPOINT"),
		IntlEndpoint:         os.Getenv("WORKBUDDY_INTL_ENDPOINT"),
		AllowInsecureAuthURL: os.Getenv("WORKBUDDY_ALLOW_INSECURE_AUTH_URL") == "1",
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
