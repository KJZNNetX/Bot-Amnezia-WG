// Package staticfs embeds webapp/static/* into the standalone vpn-control binary.
package staticfs

import "embed"

//go:embed static/*
var FS embed.FS
