package acmeclient

import (
	"context"
	"strings"
	"sync"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/modules"
)

// moduleSolver führt ein aktiviertes DNS-Modul aus. Die in present extrahierten Werte (z. B. die Record-ID)
// werden je TXT gemerkt und an cleanup übergeben.
type moduleSolver struct {
	m    *modules.Manifest
	cred map[string]string
	mu   sync.Mutex
	vars map[string]map[string]string
}

func newModuleSolver(id string, credentialsJSON []byte) (DNSChallengeSolver, error) {
	m, ok := modules.Lookup(modules.KindDNS, id)
	if !ok {
		return nil, i18n.New("msg.api.module_not_active", id)
	}
	cred, err := modules.Values(credentialsJSON)
	if err != nil {
		return nil, err
	}
	if err := m.CheckRequired(cred, nil); err != nil {
		return nil, err
	}
	return &moduleSolver{m: m, cred: cred, vars: map[string]map[string]string{}}, nil
}

func (s *moduleSolver) recVars(fqdn, value string) map[string]string {
	fqdn = strings.TrimSuffix(strings.ToLower(fqdn), ".")
	zone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.cred["zone"])), ".")
	name := strings.TrimSuffix(fqdn, "."+zone)
	if fqdn == zone {
		name = "@"
	}
	return map[string]string{"fqdn": fqdn, "name": name, "value": value}
}

func (s *moduleSolver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	out, err := s.m.Run(ctx, "present", modules.Vars{"cred": s.cred, "rec": s.recVars(fqdn, txtValue)})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.vars[fqdn+"|"+txtValue] = out
	s.mu.Unlock()
	return nil
}

func (s *moduleSolver) CleanUpTXT(ctx context.Context, fqdn, txtValue string) error {
	s.mu.Lock()
	prev := s.vars[fqdn+"|"+txtValue]
	delete(s.vars, fqdn+"|"+txtValue)
	s.mu.Unlock()
	if prev == nil {
		return nil // present ist gescheitert, es gibt nichts aufzuräumen
	}
	_, err := s.m.Run(ctx, "cleanup", modules.Vars{"cred": s.cred, "rec": s.recVars(fqdn, txtValue), "var": prev})
	return err
}
