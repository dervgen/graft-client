// Package plugins embeds the single-source-of-truth curated MCP plugin preset
// catalog (plugins/catalog.json) for in-binary consumption by graft-agent.
package plugins

import _ "embed"

// CatalogJSON holds the raw bytes of plugins/catalog.json, the single SSOT
// curated MCP plugin preset catalog.
//
//go:embed catalog.json
var CatalogJSON []byte
