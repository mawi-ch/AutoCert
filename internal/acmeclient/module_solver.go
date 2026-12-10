package acmeclient

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/modules"
)

// moduleSolver runs an enabled DNS module. The values extracted in present (e.g. the record ID)
// are remembered per TXT and passed to cleanup. For RRset APIs, rec.values returns all TXT values that
// should currently exist under the same name (wildcard + apex in one order).
type moduleSolver struct {
	m      *modules.Manifest
	cred   map[string]string
	mu     sync.Mutex
	vars   map[string]map[string]string
	values map[string][]string // fqdn → active TXT values
}

var (
	providerRunMuLock sync.Mutex
	providerRunMuMap  = map[string]*sync.Mutex{}
)

func lockProvider(key string) func() {
	providerRunMuLock.Lock()
	mu, ok := providerRunMuMap[key]
	if !ok {
		mu = &sync.Mutex{}
		providerRunMuMap[key] = mu
	}
	providerRunMuLock.Unlock()
	mu.Lock()
	return mu.Unlock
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

func (s *moduleSolver) providerLockKey() string {
	zone := s.cred["zone"]
	if strings.TrimSpace(zone) == "" {
		zone = s.cred["zone_name"]
	}
	return s.m.ID + "|" + strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
}

func (s *moduleSolver) recVars(fqdn, value string, values []string) map[string]string {
	fqdn = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	zone := s.cred["zone"]
	if strings.TrimSpace(zone) == "" {
		zone = s.cred["zone_name"]
	}
	zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	name := fqdn
	if fqdn == zone {
		name = "@"
	} else if zone != "" {
		name = strings.TrimSuffix(fqdn, "."+zone)
	}
	return map[string]string{"fqdn": fqdn, "name": name, "value": value, "values": strings.Join(values, "\n")}
}

func (s *moduleSolver) PresentTXT(ctx context.Context, fqdn, txtValue string) error {
	unlock := lockProvider(s.providerLockKey())
	defer unlock()
	fqdn = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	s.mu.Lock()
	values := append(slices.Clone(s.values[fqdn]), txtValue)
	s.mu.Unlock()
	out, err := s.m.Run(ctx, "present", modules.Vars{"cred": maps.Clone(s.cred), "rec": s.recVars(fqdn, txtValue, values)})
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
	unlock := lockProvider(s.providerLockKey())
	defer unlock()
	fqdn = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	s.mu.Lock()
	prev := s.vars[fqdn+"|"+txtValue]
	delete(s.vars, fqdn+"|"+txtValue)
	rest := slices.DeleteFunc(slices.Clone(s.values[fqdn]), func(v string) bool { return v == txtValue })
	s.values[fqdn] = rest
	s.mu.Unlock()
	if prev == nil {
		return nil // present failed, there is nothing to clean up
	}
	_, err := s.m.Run(ctx, "cleanup", modules.Vars{"cred": maps.Clone(s.cred), "rec": s.recVars(fqdn, txtValue, rest), "var": prev})
	return err
}
