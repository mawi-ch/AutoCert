package acmeclient

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/modules"
)

// moduleSolver führt ein aktiviertes DNS-Modul aus. Die in present extrahierten Werte (z. B. die Record-ID)
// werden je TXT gemerkt und an cleanup übergeben. Für RRset-APIs liefert rec.values alle TXT-Werte, die
// gerade unter demselben Namen stehen sollen (Wildcard + Apex in einer Bestellung).
type moduleSolver struct {
	m      *modules.Manifest
	cred   map[string]string
	mu     sync.Mutex
	vars   map[string]map[string]string
	values map[string][]string // fqdn → aktive TXT-Werte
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
	return &moduleSolver{m: m, cred: cred, vars: map[string]map[string]string{}, values: map[string][]string{}}, nil
}

func (s *moduleSolver) recVars(fqdn, value string, values []string) map[string]string {
	fqdn = strings.TrimSuffix(strings.ToLower(fqdn), ".")
	zone := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.cred["zone"])), ".")
	name := strings.TrimSuffix(fqdn, "."+zone)
	if fqdn == zone {
		name = "@"
	}
	return map[string]string{"fqdn": fqdn, "name": name, "value": value, "values": strings.Join(values, "\n")}
}

func (s *moduleSolver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	s.mu.Lock()
	values := append(slices.Clone(s.values[fqdn]), txtValue)
	s.mu.Unlock()
	out, err := s.m.Run(ctx, "present", modules.Vars{"cred": s.cred, "rec": s.recVars(fqdn, txtValue, values)})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.vars[fqdn+"|"+txtValue] = out
	s.values[fqdn] = append(s.values[fqdn], txtValue)
	s.mu.Unlock()
	return nil
}

func (s *moduleSolver) CleanUpTXT(ctx context.Context, fqdn, txtValue string) error {
	s.mu.Lock()
	prev := s.vars[fqdn+"|"+txtValue]
	delete(s.vars, fqdn+"|"+txtValue)
	rest := slices.DeleteFunc(slices.Clone(s.values[fqdn]), func(v string) bool { return v == txtValue })
	s.values[fqdn] = rest
	s.mu.Unlock()
	if prev == nil {
		return nil // present ist gescheitert, es gibt nichts aufzuräumen
	}
	_, err := s.m.Run(ctx, "cleanup", modules.Vars{"cred": s.cred, "rec": s.recVars(fqdn, txtValue, rest), "var": prev})
	return err
}
