//go:build !windows

package winsvc

import (
	"context"
	"errors"
)

var errNotWindows = errors.New("Windows-Dienstbetrieb wird nur unter Windows unterstützt")

func IsService() bool { return false }

func Run(string, func(ctx context.Context)) error { return errNotWindows }

func Install(string, string, string, bool, ...string) error { return errNotWindows }

func Uninstall(string) error { return errNotWindows }

func Status(string) error { return errNotWindows }
