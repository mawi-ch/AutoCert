// Package seed embeds the signed official modules shipped with the server (a copy of a release of
// github.com/mawi-ch/AutoCert-Modules: catalog.json plus one <id>.zip per module). The server installs them at
// startup so AutoCert works without access to the catalog.
package seed

import "embed"

//go:embed catalog.json *.zip
var FS embed.FS
