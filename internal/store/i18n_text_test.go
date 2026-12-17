package store

import (
	"errors"
	"fmt"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

func TestErrText(t *testing.T) {
	wrapped := fmt.Errorf("deploy: %w", i18n.New("msg.deploy.ssh_config_incomplete", "nginx"))
	if got := ErrText(wrapped); got.Key != "msg.deploy.ssh_config_incomplete" || len(got.Args) != 1 || got.Args[0] != "nginx" {
		t.Fatalf("localizable error not kept: %+v", got)
	}
	if got := ErrText(errors.New("dial tcp: connection refused")); got.Key != "msg.alert.error" || got.Args[0] != "dial tcp: connection refused" {
		t.Fatalf("technical error not kept raw: %+v", got)
	}
}
