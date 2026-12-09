package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/winsvc"
)

const windowsServiceName = "AutoCert"

func isWindowsService() bool { return winsvc.IsService() }

func runAsWindowsService(run func(ctx context.Context)) error {
	return winsvc.Run(windowsServiceName, run)
}

func handleServiceCommand(action string) error {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "install":
		if err := winsvc.Install(windowsServiceName, "AutoCert Enterprise PKI & ACME Server",
			"AutoCert – certificate lifecycle, internal PKI, ACME and Windows AD auto-enrollment", false); err != nil {
			return err
		}
		fmt.Printf("Start with: sc start %s\n", windowsServiceName)
		return nil
	case "uninstall", "remove":
		return winsvc.Uninstall(windowsServiceName)
	case "status":
		return winsvc.Status(windowsServiceName)
	default:
		return fmt.Errorf("unbekannter --service Befehl %q (erlaubt: install, uninstall, status)", action)
	}
}
