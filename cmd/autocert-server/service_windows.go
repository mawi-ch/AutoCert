//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsServiceName = "AutoCert"

func isWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type winServiceHandler struct {
	run func(ctx context.Context)
}

func (h *winServiceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.run(ctx)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			cancel()
			<-done
			return false, 0
		}
	}
	cancel()
	<-done
	return false, 0
}

func runAsWindowsService(run func(ctx context.Context)) error {
	return svc.Run(windowsServiceName, &winServiceHandler{run: run})
}

func handleServiceCommand(action string) error {
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	exePath, _ = filepath.Abs(exePath)

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("Windows Service Manager nicht erreichbar (als Administrator ausführen): %w", err)
	}
	defer m.Disconnect()

	switch strings.ToLower(strings.TrimSpace(action)) {
	case "install":
		if existing, err := m.OpenService(windowsServiceName); err == nil {
			existing.Close()
			return fmt.Errorf("Dienst %q ist bereits installiert", windowsServiceName)
		}
		s, err := m.CreateService(windowsServiceName, exePath, mgr.Config{
			DisplayName: "AutoCert Enterprise PKI & ACME Server",
			Description: "AutoCert – Zertifikats-Lebenszyklus, interne PKI, ACME und Windows AD Auto-Enrollment",
			StartType:   mgr.StartAutomatic,
		})
		if err != nil {
			return err
		}
		s.Close()
		fmt.Printf("Windows-Dienst %q erfolgreich installiert (%s).\nStarten mit: sc start %s\n", windowsServiceName, exePath, windowsServiceName)
		return nil

	case "uninstall", "remove":
		s, err := m.OpenService(windowsServiceName)
		if err != nil {
			return fmt.Errorf("Dienst %q nicht gefunden: %w", windowsServiceName, err)
		}
		defer s.Close()
		if err := s.Delete(); err != nil {
			return err
		}
		fmt.Printf("Windows-Dienst %q entfernt.\n", windowsServiceName)
		return nil

	case "status":
		s, err := m.OpenService(windowsServiceName)
		if err != nil {
			return fmt.Errorf("Dienst %q nicht installiert: %w", windowsServiceName, err)
		}
		defer s.Close()
		st, err := s.Query()
		if err != nil {
			return err
		}
		fmt.Printf("Dienst %q Status: %v\n", windowsServiceName, st.State)
		return nil

	default:
		return fmt.Errorf("unbekannter --service Befehl %q (erlaubt: install, uninstall, status)", action)
	}
}
