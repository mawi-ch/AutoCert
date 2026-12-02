//go:build !windows

package main

import (
	"context"
	"fmt"
)

func isWindowsService() bool { return false }

func runAsWindowsService(_ func(ctx context.Context)) error {
	return fmt.Errorf("Windows-Service-Modus wird nur unter Windows unterstützt")
}

func handleServiceCommand(_ string) error {
	return fmt.Errorf("--service ist nur unter Windows verfügbar (unter Linux bitte systemd-Unit deploy/systemd/autocert.service nutzen)")
}
