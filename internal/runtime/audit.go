package runtime

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

var (
	reSectionProxyGroups   = regexp.MustCompile(`^[ \t]*proxy-groups:[ \t]*$`)
	reSectionRuleProviders = regexp.MustCompile(`^[ \t]*rule-providers:[ \t]*$`)
	reTopLevel             = regexp.MustCompile(`^[^ \t]`)
	reIsName               = regexp.MustCompile(`^[ \t]*-[ \t]*name:[ \t]*`)
	reType                 = regexp.MustCompile(`^[ \t]+type:[ \t]*`)
	reUse                  = regexp.MustCompile(`^[ \t]+use:[ \t]*`)
	reFilter               = regexp.MustCompile(`^[ \t]+filter:[ \t]*`)
	reProxies              = regexp.MustCompile(`^[ \t]+proxies:[ \t]*$`)
	reListMember           = regexp.MustCompile(`^[ \t]+-[ \t]`)
	reProviderKey          = regexp.MustCompile(`^[ \t]+[A-Za-z0-9_-]+:[ \t]*$`)
)

func unquote(s string) string {
	s = strings.TrimLeft(s, " \t")
	s = strings.TrimPrefix(s, "\"")
	s = strings.TrimRight(s, " \t")
	s = strings.TrimSuffix(s, "\"")
	return s
}

type auditResult struct {
	directType, directFilter string
	relayType, relayFilter   string
	paypal, risk, ai         string
	providers                string
}

// auditScan is the Go port of the reference handler's single-pass awk state
// machine over the audit config. Each field mirrors one awk variable.
type auditScan struct {
	section               int
	cur, typ              string
	usePresent, inProxies bool
	n                     int
	members               []string
	dType, dFilter        string
	rType, rFilter        string
	pIso, kIso, aIso      string
	providers             int
}

func (s *auditScan) isolate() string {
	if s.typ != "select" {
		return "false"
	}
	if s.usePresent {
		return "false"
	}
	if s.n == 0 {
		return "unknown"
	}
	for _, m := range s.members {
		if m != policy.PoolDirect && m != policy.PoolRelay && m != "REJECT" {
			return "false"
		}
	}
	return "true"
}

func (s *auditScan) finishBlock() {
	switch s.cur {
	case policy.PoolDirect:
		s.dType = s.typ
	case policy.PoolRelay:
		s.rType = s.typ
	case policy.GroupPayPal:
		s.pIso = s.isolate()
	case policy.GroupRisk:
		s.kIso = s.isolate()
	case policy.GroupAI:
		s.aIso = s.isolate()
	}
	s.cur = ""
}

func (s *auditScan) flush() {
	if s.cur != "" {
		s.finishBlock()
	}
}

// line feeds one config line through the state machine.
func (s *auditScan) line(line string) {
	if reSectionProxyGroups.MatchString(line) {
		s.section = 1
		return
	}
	if reSectionRuleProviders.MatchString(line) {
		s.flush()
		s.section = 2
		return
	}
	if s.section == 2 {
		if reTopLevel.MatchString(line) {
			s.section = 0
			return
		}
		if reProviderKey.MatchString(line) {
			s.providers++
		}
		return
	}
	if s.section != 1 {
		return
	}
	if reTopLevel.MatchString(line) {
		s.flush()
		s.section = 0
		return
	}
	s.groupLine(line)
}

// groupLine handles one line inside the proxy-groups section.
func (s *auditScan) groupLine(line string) {
	if reIsName.MatchString(line) {
		s.flush()
		s.cur = unquote(reIsName.ReplaceAllString(line, ""))
		s.typ, s.usePresent, s.n, s.inProxies = "", false, 0, false
		s.members = nil
		return
	}
	if s.cur == "" {
		return
	}
	if reType.MatchString(line) {
		s.typ = unquote(reType.ReplaceAllString(line, ""))
		return
	}
	if reUse.MatchString(line) {
		s.usePresent = true
		return
	}
	if reFilter.MatchString(line) {
		f := unquote(reFilter.ReplaceAllString(line, ""))
		if s.cur == policy.PoolDirect {
			s.dFilter = f
		} else if s.cur == policy.PoolRelay {
			s.rFilter = f
		}
		return
	}
	if reProxies.MatchString(line) {
		s.inProxies = true
		return
	}
	s.proxyMember(line)
}

func (s *auditScan) proxyMember(line string) {
	if !s.inProxies {
		return
	}
	if reListMember.MatchString(line) {
		s.members = append(s.members, unquote(reListMember.ReplaceAllString(line, "")))
		s.n++
		return
	}
	if strings.Trim(line, " \t") != "" {
		s.inProxies = false
	}
}

// filterState maps a pool's (type, filter) to expected/abnormal/unknown.
func filterState(typ, filter, expect string) string {
	if typ == "" {
		return "unknown"
	}
	if filter == expect {
		return "expected"
	}
	if filter == "" {
		return "unknown"
	}
	return "abnormal"
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// auditSummary runs the awk-equivalent scan over the audit config.
func auditSummary(cfg platform.Config, audit string) (auditResult, bool) {
	b, err := os.ReadFile(audit)
	if err != nil {
		return auditResult{}, false
	}
	s := &auditScan{pIso: "unknown", kIso: "unknown", aIso: "unknown"}
	for _, line := range strings.Split(string(b), "\n") {
		s.line(line)
	}
	s.flush()
	return auditResult{
		directType: dashIfEmpty(s.dType), directFilter: filterState(s.dType, s.dFilter, policy.ExpectDirectFilter),
		relayType: dashIfEmpty(s.rType), relayFilter: filterState(s.rType, s.rFilter, policy.ExpectRelayFilter),
		paypal: s.pIso, risk: s.kIso, ai: s.aIso,
		providers: itoa(s.providers),
	}, true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func countMrsFiles(cfg platform.Config) int {
	n := 0
	entries, err := os.ReadDir(filepath.Join(cfg.OpenClashDir, "rule_provider"))
	if err != nil {
		return 0
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".mrs") {
			n++
		}
	}
	return n
}

type finding struct {
	id, status, detail string
}

// findingSet accumulates audit findings and the pass/warn/fail/unknown tally.
type findingSet struct {
	items                         []finding
	nPass, nWarn, nFail, nUnknown int
}

func (fs *findingSet) add(id, status, detail string) {
	fs.items = append(fs.items, finding{id, status, redacted(detail)})
	switch status {
	case "pass":
		fs.nPass++
	case "warn":
		fs.nWarn++
	case "fail":
		fs.nFail++
	default:
		fs.nUnknown++
	}
}

func (fs *findingSet) array() []any {
	arr := make([]any, 0, len(fs.items))
	for _, f := range fs.items {
		arr = append(arr, map[string]any{
			"id":     f.id,
			"status": f.status,
			"detail": f.detail,
		})
	}
	return arr
}

func (fs *findingSet) summary() map[string]any {
	return map[string]any{
		"pass":    fs.nPass,
		"warn":    fs.nWarn,
		"fail":    fs.nFail,
		"unknown": fs.nUnknown,
	}
}

// auditFacts holds the parsed audit-config facts used by Audit.
type auditFacts struct {
	directType, directFilter  string
	relayType, relayFilter    string
	isoPayPal, isoRisk, isoAI string
	providers                 string
}

func loadAuditFacts(cfg platform.Config, auditCfg string) auditFacts {
	f := auditFacts{
		directFilter: "unknown", relayFilter: "unknown",
		isoPayPal: "unknown", isoRisk: "unknown", isoAI: "unknown",
	}
	if res, ok := auditSummary(cfg, auditCfg); ok {
		f.directType, f.directFilter = res.directType, res.directFilter
		f.relayType, f.relayFilter = res.relayType, res.relayFilter
		f.isoPayPal, f.isoRisk, f.isoAI = res.paypal, res.risk, res.ai
		f.providers = res.providers
	}
	if f.directType == "-" {
		f.directType = ""
	}
	if f.relayType == "-" {
		f.relayType = ""
	}
	return f
}

func addPoolAndGroupFindings(fs *findingSet, f auditFacts) {
	if f.directType == "fallback" && f.relayType == "fallback" {
		fs.add("self_host_pools", "pass", "direct/relay pools stay fallback")
	} else {
		fs.add("self_host_pools", "warn", "pool type differs or unavailable")
	}
	for _, pair := range [][2]string{{"paypal", f.isoPayPal}, {"risk", f.isoRisk}, {"ai", f.isoAI}} {
		id, val := pair[0], pair[1]
		switch val {
		case "true":
			fs.add("sensitive_"+id, "pass", "self-host only")
		case "false":
			fs.add("sensitive_"+id, "fail", "non-self-host member or type/source violation")
		default:
			fs.add("sensitive_"+id, "unknown", "not determinable")
		}
	}
}

func ruleSetState(cfg platform.Config, auditCfg, pid string, hasPid bool) stateText {
	ruleState := stUnknown
	if isRegular(auditCfg) {
		ruleState = stConfigured
	}
	if hasPid && cfg.CoreConfigMatch(pid, auditCfg) {
		ruleState = stLoaded
	}
	return ruleState
}

func addRuleSetFinding(fs *findingSet, ruleState stateText, providers string, onDisk int) {
	switch ruleState.code {
	case "loaded":
		if pn := atoiOrZero(providers); pn > 0 {
			fs.add("rule_sets", "pass", "providers in config: "+providers+", mrs on disk: "+itoa(onDisk))
		} else {
			fs.add("rule_sets", "warn", "no rule providers declared in loaded config")
		}
	case "configured":
		fs.add("rule_sets", "warn", "providers declared in config ("+providers+"), core load unconfirmed")
	default:
		fs.add("rule_sets", "unknown", "rule providers not determinable")
	}
}

func poolsObject(f auditFacts, c statusCodes) map[string]any {
	poolState := stUnknown
	if f.directType != "" && f.relayType != "" {
		poolState = stConfigured
	}
	c.set("pools", poolState)
	return map[string]any{
		policy.KeyDirect: map[string]any{
			"name":   policy.PoolDirect,
			"type":   strOrNull(f.directType),
			"filter": f.directFilter,
			"state":  poolState.zh,
		},
		policy.KeyRelay: map[string]any{
			"name":   policy.PoolRelay,
			"type":   strOrNull(f.relayType),
			"filter": f.relayFilter,
			"state":  poolState.zh,
		},
	}
}

func sensitiveGroupsObject(f auditFacts) map[string]any {
	return map[string]any{
		policy.KeyPayPal: map[string]any{"name": policy.GroupPayPal, "isolated": boolOrNull(f.isoPayPal)},
		policy.KeyRisk:   map[string]any{"name": policy.GroupRisk, "isolated": boolOrNull(f.isoRisk)},
		policy.KeyAI:     map[string]any{"name": policy.GroupAI, "isolated": boolOrNull(f.isoAI)},
	}
}

// Audit builds the audit JSON object. The second return value is the §20
// state code per block (pools, rule_sets, ports) plus the code of the fixed
// ports.note text, for the additive result envelope; every legacy string
// (including the Chinese state values and the note) is unchanged.
func Audit(cfg platform.Config) (map[string]any, map[string]string) {
	var fs findingSet
	c := statusCodes{}
	auditCfg := cfg.ResolveAuditConfig()
	pid, hasPid := cfg.FindCorePID()
	facts := loadAuditFacts(cfg, auditCfg)

	addPoolAndGroupFindings(&fs, facts)
	onDisk := countMrsFiles(cfg)
	ruleState := ruleSetState(cfg, auditCfg, pid, hasPid)
	addRuleSetFinding(&fs, ruleState, facts.providers, onDisk)
	c.set("rule_sets", ruleState)
	c.set("ports", stUnknown)
	c["ports_note"] = "passive_read_only"
	if hasPid {
		fs.add("runtime", "pass", "core running")
	} else {
		fs.add("runtime", "warn", "core not running")
	}

	mixedPort := uciMixedPortValue(cfg.UCIGet("mixed_port"))
	return map[string]any{
		"pools":            poolsObject(facts, c),
		"sensitive_groups": sensitiveGroupsObject(facts),
		"rule_sets": map[string]any{
			"in_config": intOrNull(facts.providers),
			"on_disk":   onDisk,
			"state":     ruleState.zh,
		},
		"ports": map[string]any{
			"mixed_port": strOrNull(mixedPort),
			"listening":  stUnknown.zh,
			"note":       "P1 被动只读，不做主动探测",
		},
		"findings": fs.array(),
		"summary":  fs.summary(),
	}, c
}

func boolOrNull(v string) any {
	switch v {
	case "true":
		return true
	case "false":
		return false
	default:
		return nil
	}
}

func intOrNull(v string) any {
	if v == "" {
		return nil
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return nil
		}
	}
	return atoiOrZero(v)
}

func atoiOrZero(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// Snapshots builds the snapshots body. A missing directory returns errCode
// "E_UNAVAILABLE" (body nil); the envelope is added by surface.
func Snapshots(cfg platform.Config) (map[string]any, string) {
	if !isDir(cfg.SnapshotDir) {
		return nil, "E_UNAVAILABLE"
	}
	items, total, truncated, latestEpoch, latestMtime := cfg.Snapshots(cfg.MaxSnapshots)
	arr := make([]any, 0, len(items))
	for _, it := range items {
		arr = append(arr, map[string]any{
			"name":  clean(it.Name),
			"size":  it.Size,
			"mtime": strOrNull(clean(it.Mtime)),
		})
	}
	return map[string]any{
		"dir":          clean(cfg.SnapshotDir),
		"total":        total,
		"truncated":    truncated,
		"latest_epoch": latestEpoch,
		"latest_mtime": strOrNull(clean(latestMtime)),
		"snapshots":    arr,
	}, ""
}
