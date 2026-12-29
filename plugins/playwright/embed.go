// Package playwrightassets embeds the bundled optional Playwright MCP stdio
// server assets so standalone graft-agent binaries can materialize them into
// <DataDir>/plugins/playwright without requiring a git checkout of graft-client.
package playwrightassets

import _ "embed"

// Embedded source files for @graft-client/plugin-playwright.
var (
	//go:embed server.mjs
	ServerMJS []byte

	//go:embed policy.mjs
	PolicyMJS []byte

	//go:embed package.json
	PackageJSON []byte

	//go:embed lib/schemas.mjs
	LibSchemasMJS []byte

	//go:embed lib/http_pin.mjs
	LibHTTPPinMJS []byte

	//go:embed lib/tool_handlers.mjs
	LibToolHandlersMJS []byte
)
