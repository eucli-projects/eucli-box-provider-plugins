package main

import (
	"fmt"
	"os"

	"eucli-box-provider-plugins/provider-plugins/openai-chatgpt/internal/datamigration"
	"eucli-box-provider-plugins/provider-plugins/openai-chatgpt/internal/openai"
	"eucli-box-provider-plugins/provider-plugins/openai-chatgpt/internal/protocol"
)

const (
	pluginID    = "openai-chatgpt"
	dataVersion = "1.0.0"
)

func main() {
	if datamigration.IsMode(os.Args[1:]) {
		os.Exit(datamigration.Run(os.Args[1:], dataVersion, os.Stdout))
	}
	driver := openai.NewDriver(openai.Options{
		IssuerURL:  os.Getenv("EUCLI_OPENAI_CHATGPT_ISSUER_URL"),
		APIBaseURL: os.Getenv("EUCLI_OPENAI_CHATGPT_API_BASE_URL"),
		AppName:    os.Getenv("EUCLI_OPENAI_CHATGPT_APP_NAME"),
	})
	if err := protocol.Serve(protocol.ServeOptions{
		PluginID:  pluginID,
		Protocols: []string{"openai_responses"},
		Driver:    driver,
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
