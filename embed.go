package wgpanel

import "embed"

// WebDistFS embeds the compiled React frontend bundle from web/dist.
//
//go:embed all:web/dist
var WebDistFS embed.FS
