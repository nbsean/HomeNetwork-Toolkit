// Command homenet is a single static binary that backs the luci-app-homenet
// read-only rpcd object and (in later milestones) the homenet CLI.
package main

import (
	"os"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/surface"
)

func main() {
	os.Exit(surface.Main(os.Args))
}
