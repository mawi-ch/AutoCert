//go:build windows

// Package winsvc wraps the Windows service operation shared by server and agent.
package winsvc

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// IsService reports whether the process was started by the Windows Service Control Manager.
func IsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type handler struct {
	run func(ctx context.Context)
}

func (h *handler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.run(ctx)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		case <-done:
			// run ended on its own (e.g. configuration error): exit code ≠ 0 so the recovery kicks in.
			cancel()
			return false, 1
		}
	}
}

// Run blocks until the service is stopped; run receives a context that is cancelled on stop.
func Run(name string, run func(ctx context.Context)) error {
	return svc.Run(name, &handler{run: run})
}

// Install creates the service with autostart; args are passed to the exe on start.
// After a crash Windows restarts the service after 30 seconds.
func Install(name, displayName, description string, start bool, args ...string) error {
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
	if existing, err := m.OpenService(name); err == nil {
		existing.Close()
		return fmt.Errorf("Dienst %q ist bereits installiert", name)
	}
	s, err := m.CreateService(name, exePath, mgr.Config{
		DisplayName: displayName,
		Description: description,
		StartType:   mgr.StartAutomatic,
	}, args...)
	if err != nil {
		return err
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Minute},
	}, uint32((24 * time.Hour).Seconds()))
	if start {
		if err := s.Start(); err != nil {
			return fmt.Errorf("Dienst %q installiert, Start fehlgeschlagen: %w", name, err)
		}
	}
	fmt.Printf("Windows-Dienst %q installiert (%s).\n", name, exePath)
	return nil
}

// Uninstall stops and removes the service.
func Uninstall(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("Windows Service Manager nicht erreichbar (als Administrator ausführen): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("Dienst %q nicht gefunden: %w", name, err)
	}
	defer s.Close()
	_, _ = s.Control(svc.Stop)
	if err := s.Delete(); err != nil {
		return err
	}
	fmt.Printf("Windows-Dienst %q entfernt.\n", name)
	return nil
}

// Status prints the current service state.
func Status(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("Windows Service Manager nicht erreichbar (als Administrator ausführen): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("Dienst %q nicht installiert: %w", name, err)
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return err
	}
	fmt.Printf("Dienst %q Status: %v\n", name, st.State)
	return nil
}
