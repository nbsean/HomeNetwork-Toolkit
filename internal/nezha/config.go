package nezha

import (
	"errors"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// Section is the non-secret nezha section of a validated intent.
type Section struct {
	Enabled          bool
	PanelRef, PATRef string
	Whitelist        []int
	Tools            []string
}

// SectionOf reads the normalized intent document (nil -> zero section).
func SectionOf(doc map[string]any) Section {
	var s Section
	m, _ := doc["nezha"].(map[string]any)
	if m == nil {
		return s
	}
	s.Enabled, _ = m["enabled"].(bool)
	s.PanelRef, _ = m["panel_ref"].(string)
	s.PATRef, _ = m["pat_ref"].(string)
	for _, x := range anyList(m["vps_whitelist"]) {
		if n, ok := x.(int); ok {
			s.Whitelist = append(s.Whitelist, n)
		}
	}
	for _, x := range anyList(m["tools"]) {
		if t, ok := x.(string); ok {
			s.Tools = append(s.Tools, t)
		}
	}
	return s
}

func anyList(x any) []any {
	l, _ := x.([]any)
	return l
}

// Config is the resolved pull configuration (credentials in memory only).
type Config struct {
	Section
	URL, Token string
}

// ErrNotConfigured: nezha disabled, the intent invalid, or a reference
// missing. Its text never carries a value.
var ErrNotConfigured = errors.New("nezha not configured")

// LoadConfig resolves the intent section and its two credentials.
func LoadConfig(etc string) (cfg Config, failure error) {
	stable, e := intent.ReadFence(etc)
	if e != nil {
		return Config{}, e
	}
	defer func() {
		if !stable() {
			cfg = Config{}
			failure = platform.ErrLocked
		}
	}()
	st, err := vault.Load(etc)
	if err != nil {
		return Config{}, ErrNotConfigured
	}
	l, err := intent.Load(etc, st)
	if err != nil || !l.Present || !l.Valid {
		return Config{}, ErrNotConfigured
	}
	c := Config{Section: SectionOf(l.Doc)}
	url, ok1 := st.Cred(c.PanelRef)
	tok, ok2 := st.Cred(c.PATRef)
	if !c.Enabled || !ok1 || !ok2 || url.Type != vault.TypeURL || tok.Type != vault.TypeToken {
		return Config{}, ErrNotConfigured
	}
	c.URL, c.Token = url.Value, tok.Value
	return c, nil
}
