// SPDX-License-Identifier: GPL-3.0-or-later

package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v1.6.0 PR C: adoption of an existing OpenClash configuration into the
// fixed v4 intent (decision D3). Adopt is pure: it reads the bounded YAML
// view and the selected UCI values the caller passes in, and returns an
// intent document, the credentials to store, and a redacted report. The
// report never carries a URL, domain, IP address, credential or file
// content: sources are hash prefixes and values are classes. The report is
// typed (compact code) and handed out as a JSON-decoded map.

// AdoptInput is everything adoption reads.
type AdoptInput struct {
	Config  []byte            // the active OpenClash YAML (source file)
	UCI     map[string]string // openclash.config.* values (selected keys)
	Running []byte            // the running copy (optional): its extra rule providers are reported as injected
	Hooks   AdoptHooks
	// ProviderFiles (v1.6.0 PR V): cached provider files of the
	// self-hosted providers, by provider name (read on the router).
	ProviderFiles map[string][]byte
	// Subscriptions (v2.0.0): OpenClash subscription entries (config name ->
	// subscribe URL, from UCI config_subscribe). A config whose nodes were
	// expanded inline adopts the entry named like the config file.
	Subscriptions map[string]string
}

// AdoptHooks are the router-side counts adoption reports (D5).
type AdoptHooks struct {
	OverwriteLines int // non-comment lines of openclash_custom_overwrite.sh
	DNSServers     int // enabled openclash dns_servers sections
	DnsmasqServers int // dhcp.@dnsmasq[0].server entries
}

// Adoption is the result of Adopt.
type Adoption struct {
	Doc    map[string]any
	Creds  []intent.NewCred
	Report map[string]any
	Errors vault.ValidationErrors
	// Seeds (v1.6.0): adopted airport id -> source provider name; the
	// adoption seeds sub_<id>.yaml from that provider's cache.
	Seeds map[string]string
}

// Severity of a dropped item.
const (
	DropBlocker = "blocker" // apply refused until resolved
	DropSignoff = "signoff" // apply needs the explicit confirmation
)

type adDrop struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Count    int    `json:"count"`
}

type adSub struct {
	Name     string `json:"name"`
	Src      string `json:"src"`
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
	ID       string `json:"id,omitempty"`
	Role     string `json:"role,omitempty"`
	Priority int    `json:"priority,omitempty"`
	Filter   bool   `json:"filter,omitempty"`
}

type adSet struct {
	Name     string `json:"name"`
	Behavior string `json:"behavior,omitempty"`
	Format   string `json:"format,omitempty"`
	Type     string `json:"type,omitempty"`
	Interval int    `json:"interval_s,omitempty"`
	Src      string `json:"src,omitempty"`
	Builtin  string `json:"builtin_equivalent,omitempty"`
	Status   string `json:"status"`
	ID       string `json:"id,omitempty"`
}

type adRule struct {
	Pos       int    `json:"pos"`
	Type      string `json:"type"`
	Match     string `json:"match,omitempty"`
	Target    string `json:"target"`
	NoResolve bool   `json:"no_resolve,omitempty"`
	V4        string `json:"v4,omitempty"`
	Status    string `json:"status"`
	Reason    string `json:"reason,omitempty"`
}

type adGroup struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Members   int    `json:"members"`
	Providers int    `json:"providers"`
	V4        string `json:"v4,omitempty"`
	Status    string `json:"status"`
	Reason    string `json:"reason,omitempty"`
}

type adListener struct {
	Type   string `json:"type"`
	Port   int    `json:"port"`
	Listen string `json:"listen"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

type adUCI struct {
	Key  string `json:"key"`
	From string `json:"from"`
	To   string `json:"to"`
}

type adReport struct {
	OK            bool         `json:"ok"`
	Subscriptions []adSub      `json:"subscriptions"`
	RuleSets      []adSet      `json:"rule_sets"`
	Rules         []adRule     `json:"rules"`
	Groups        []adGroup    `json:"groups"`
	Listeners     []adListener `json:"listeners"`
	Invariants    struct {
		RouterSelfProxy   string `json:"router_self_proxy"`
		RouterSelfProxyOK bool   `json:"router_self_proxy_ok"`
		RedirectDNS       string `json:"enable_redirect_dns"`
		RedirectDNSOK     bool   `json:"enable_redirect_dns_ok"`
		DnsmasqServers    int    `json:"dnsmasq_server_lines"`
		IPv6              bool   `json:"ipv6"`
	} `json:"invariants"`
	Hooks struct {
		Overwrite int    `json:"custom_overwrite_lines"`
		DNS       int    `json:"custom_dns_servers"`
		CustomDNS string `json:"enable_custom_dns"`
		Action    string `json:"action"`
	} `json:"hooks"`
	UCIDiff []adUCI `json:"uci_diff"`
	General struct {
		IPv6      bool   `json:"ipv6"`
		FindProc  string `json:"find_process_mode,omitempty"`
		SmartCore string `json:"smart_core"`
	} `json:"general"`
	Counts struct {
		RuleSets    int `json:"rule_sets"`
		CustomRules int `json:"custom_rules"`
		Airports    int `json:"airports"`
	} `json:"counts"`
	Signoff  []string `json:"signoff"`
	Drops    []adDrop `json:"drops"`
	Blockers int      `json:"blockers"`
	Confirm  string   `json:"confirm"`
}

// adoptBusiness maps the source policy names the adoption recognises to v4
// rule targets ("|name=TARGET|" table; a string scan is smaller than a map).
const adoptBusiness = "|" + gProxies + "=PROXY|" + gCost + "=LOW_COST|" + gDirect1st + "=DIRECT_FIRST|" + gChina + "=CHINA|AI专用=AI|" +
	gAI + "=AI|高质量IP专用=HQ_IP|" + gHQ + "=HQ_IP|" + gStream + "=STREAM|" + gNetflix + "=NETFLIX|Youtube=YOUTUBE|" + gYouTube +
	"=YOUTUBE|DIRECT=DIRECT|REJECT=REJECT|REJECT-DROP=REJECT|"

func businessTarget(name string) string {
	if i := strings.Index(adoptBusiness, "|"+name+"="); i >= 0 {
		rest := adoptBusiness[i+len(name)+2:]
		return rest[:strings.IndexByte(rest, 124)]
	}
	return ""
}

// adoptBuiltin are rules v4 always emits itself (LAN and China segments),
// "|"-delimited.
const adoptBuiltin = "|IP-CIDR,10.0.0.0/8,DIRECT|IP-CIDR,172.16.0.0/12,DIRECT|IP-CIDR,192.168.0.0/16,DIRECT|IP-CIDR,127.0.0.0/8,DIRECT" +
	"|IP-CIDR,169.254.0.0/16,DIRECT|IP-CIDR,100.64.0.0/10,DIRECT|GEOSITE,cn,CHINA|GEOIP,CN,CHINA|"

// adoptBuiltinDirect: source rules whose DIRECT target the compiled config
// already covers (LAN segments and the China segment, whose group defaults
// to DIRECT); values lower-cased.
const adoptBuiltinDirect = "|GEOSITE,cn|GEOIP,cn|GEOIP,lan|GEOSITE,private|GEOIP,private|DOMAIN-SUFFIX,lan|DOMAIN-SUFFIX,local|"

// Typed intent fragments (compact code; decoded into the intent map once).
type adAirport struct {
	ID       string `json:"id"`
	Role     string `json:"role"`
	Priority int    `json:"priority"`
	Ref      string `json:"subscription_ref"`
	Label    string `json:"label"`
}

type adRuleSet struct {
	ID       string `json:"id"`
	Behavior string `json:"behavior"`
	Format   string `json:"format"`
	Ref      string `json:"url_ref,omitempty"`
	URL      string `json:"url,omitempty"` // v2.1.0: public sets stay inline
	Interval int    `json:"interval_s,omitempty"`
}

type adCustom struct {
	Type      string `json:"type"`
	Value     string `json:"value"`
	Target    string `json:"target"`
	NoResolve bool   `json:"no_resolve,omitempty"`
}

type adDoc struct {
	Schema   int          `json:"schema_version"`
	Airports []adAirport  `json:"airports"`
	RuleSets []adRuleSet  `json:"rule_sets,omitempty"`
	Custom   []adCustom   `json:"custom_rules"`
	Nodes    []adSelfNode `json:"self_nodes"`
	Pools    []adPool     `json:"self_pools"`
	General  struct {
		IPv6     bool   `json:"ipv6"`
		FindProc string `json:"find_process_mode,omitempty"`
		Landing  string `json:"default_landing_pool,omitempty"`
		LowCost  string `json:"low_cost_pool,omitempty"`
	} `json:"general"`
	Sensitive map[string]any `json:"sensitive"`
}

// adoptFixed is the rest of the adopted intent: no self-hosted nodes, pools,
// tunnels or listeners; the sensitive groups follow Proxies (no pool).
const adoptFixed = `{"tunnels":[],"personal_ref":null,"inbound":{"enabled":false,"lan_allow":[],"listeners":[]}}`

type adoptCtx struct {
	in      AdoptInput
	root    *policy.BoundedNode
	groups  map[string]*policy.BoundedNode
	order   []string
	selfPPs map[string]bool // proxy providers with override.dialer-proxy
	rep     adReport
	creds   []intent.NewCred
	used    map[string]bool
	sh      *shState          // v1.6.0 PR V: adopted self-hosted nodes
	seeds   map[string]string // v1.6.0: airport id -> source provider name
}

func srcHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return "#" + hex.EncodeToString(h[:4])
}

func (a *adoptCtx) drop(id, kind, sev, code string, n int) {
	a.rep.Drops = append(a.rep.Drops, adDrop{id, kind, sev, code, n})
}

// Adopt maps an OpenClash configuration to a v4 intent plan.
func Adopt(in AdoptInput) Adoption {
	a := &adoptCtx{in: in, groups: map[string]*policy.BoundedNode{}, selfPPs: map[string]bool{}, used: map[string]bool{}}
	root, err := policy.ParseBoundedYAML(in.Config, policy.MaxRuntimePolicyBytes, 0)
	if err != nil || root == nil || root.Kind != policy.YMap {
		return Adoption{Errors: vault.ValidationErrors{{Path: "config", Code: vault.CodeType}}}
	}
	a.root = root
	gs, _ := seqOrEmpty(get(root, "proxy-groups"))
	for _, g := range gs {
		if n := scalar(get(g, "name")); n != "" {
			a.groups[n] = g
			a.order = append(a.order, n)
		}
	}
	d := adDoc{Schema: intent.SchemaVersion}
	d.Airports = a.subscriptions()
	var ids map[string]string
	d.RuleSets, ids = a.ruleSets()
	var findProc bool
	d.Custom, findProc = a.rules(ids)
	a.groupMap()
	a.listeners()
	ipv6 := in.UCI["ipv6_enable"] == "1" // v2.0.0: IPv6 kept as the router has it
	d.General.IPv6 = ipv6
	if findProc {
		d.General.FindProc, a.rep.General.FindProc = "strict", "strict"
	}
	airports, ruleSets, custom := d.Airports, d.RuleSets, d.Custom
	// AI / HQ: pinned to the self-hosted landing pool when one was adopted
	// (airport fallback after it, as before); else they follow Proxies.
	sens := func(pools []string) map[string]any {
		return map[string]any{"pools": pools, "fail_closed": false, "fallback": "PROXY"}
	}
	d.Nodes, d.Pools = []adSelfNode{}, []adPool{}
	sig := []string{}
	if a.selfHostedDoc(&d) {
		d.Sensitive = map[string]any{"ai": sens([]string{a.sh.sensPool}), "hq_ip": sens([]string{a.sh.sensPool})}
	} else {
		d.Sensitive = map[string]any{"ai": sens([]string{}), "hq_ip": sens([]string{})}
		sig = append(sig, "sensitive_not_isolated")
	}
	if len(airports) == 0 {
		code := "no_upstream"
		if px, _ := seqOrEmpty(get(root, "proxies")); len(px) > 0 {
			code = "inline_proxies_no_subscription" // nodes expanded inline, no subscription entry to adopt
		}
		a.drop("airports", "subscription", DropBlocker, code, 0)
	}
	if len(custom) > intent.MaxRules {
		a.drop("custom_rules", "rule", DropBlocker, "too_many_rules", len(custom))
	}
	r := &a.rep
	if r.Drops == nil {
		r.Drops = []adDrop{}
	}
	u, h := in.UCI, in.Hooks
	r.Invariants.RouterSelfProxy, r.Invariants.RedirectDNS = u["router_self_proxy"], u["enable_redirect_dns"]
	r.Invariants.RouterSelfProxyOK, r.Invariants.RedirectDNSOK = u["router_self_proxy"] == "0", u["enable_redirect_dns"] == "2"
	r.Invariants.DnsmasqServers, r.Invariants.IPv6 = h.DnsmasqServers, ipv6
	if !r.Invariants.RouterSelfProxyOK {
		sig = append(sig, "router_self_proxy_kept") // never written by the cutover
	}
	r.Hooks.Overwrite, r.Hooks.DNS, r.Hooks.CustomDNS, r.Hooks.Action = h.OverwriteLines, h.DNSServers, u["enable_custom_dns"], "disable_after_backup"
	if h.OverwriteLines > 0 {
		sig = append(sig, "custom_overwrite_disabled")
	}
	if h.DNSServers > 0 || u["enable_custom_dns"] == "1" {
		sig = append(sig, "custom_dns_disabled")
	}
	for _, kv := range UCIManaged() {
		want := kv[1]
		switch kv[0] {
		case "ipv6_enable", "ipv6_dns":
			want = map[bool]string{true: "1", false: "0"}[ipv6]
		case "enable_respect_rules":
			want = "0"
		}
		if cur, ok := u[kv[0]]; !ok || cur != want {
			r.UCIDiff = append(r.UCIDiff, adUCI{kv[0], u[kv[0]], want})
		}
	}
	r.OK, r.General.IPv6, r.General.SmartCore = true, ipv6, "keep"
	r.Counts.RuleSets, r.Counts.CustomRules, r.Counts.Airports = len(ruleSets), len(custom), len(airports)
	sort.Strings(sig)
	r.Signoff = sig
	for _, d := range r.Drops {
		if d.Severity == DropBlocker {
			r.Blockers++
		}
	}
	b, _ := json.Marshal(r)
	sum := sha256.Sum256(b)
	r.Confirm = hex.EncodeToString(sum[:6])
	b, _ = json.Marshal(r)
	var rep map[string]any
	_ = json.Unmarshal(b, &rep)
	db, _ := json.Marshal(d)
	doc := decodeObj(db)
	for k, v := range decodeObj([]byte(adoptFixed)) {
		doc[k] = v
	}
	return Adoption{Doc: doc, Creds: a.creds, Report: rep, Seeds: a.seeds}
}

// decodeObj decodes a JSON object the way intent.DecodeJSON does (numbers
// as json.Number, the form intent.Validate reads).
func decodeObj(b []byte) map[string]any {
	v, _ := intent.DecodeJSON(b)
	m, _ := v.(map[string]any)
	return m
}

// subscriptions: http proxy providers without a dialer-proxy override become
// airports (URL into the vault); self-hosted providers are a blocker.
func (a *adoptCtx) subscriptions() []adAirport {
	airports := []adAirport{}
	pp := get(a.root, "proxy-providers")
	if pp == nil || pp.Kind != policy.YMap {
		return a.subscriptionEntry(airports)
	}
	first := a.firstProvider()
	names := []string{}
	for _, n := range pp.Keys {
		if n == first {
			names = append([]string{n}, names...)
		} else {
			names = append(names, n)
		}
	}
	for _, name := range names {
		p := get(pp, name)
		url := scalar(get(p, "url"))
		row := adSub{Name: name, Src: srcHash(url), Status: "drop"}
		switch {
		case scalar(get(get(p, "override"), "dialer-proxy")) != "":
			a.selfPPs[name] = true // groups over it are superseded by the v4 pools
			if !a.selfHosted(name, p, &row) {
				a.drop("provider:"+name, "self_hosted_provider", DropBlocker, row.Reason, 1)
			}
		case !strings.HasPrefix(url, "https://") || len(airports) >= intent.MaxAirports:
			row.Reason = "unsupported_url"
			a.drop("provider:"+name, "subscription", DropSignoff, row.Reason, 1)
		default:
			prio := len(airports) + 1
			id := uniqueAdoptID(name, "sub", a.used, 16)
			role := "fallback"
			if prio == 1 {
				role = "standard"
			}
			a.creds = append(a.creds, intent.NewCred{Ref: id + "_url", Cred: vault.Cred{Type: vault.TypeURL, Value: url}})
			airports = append(airports, adAirport{id, role, prio, id + "_url", truncLabel(name)})
			if a.seeds == nil {
				a.seeds = map[string]string{}
			}
			a.seeds[id] = name
			row.Status, row.ID, row.Role, row.Priority, row.Filter = "carry", id, role, prio, scalar(get(p, "filter")) != ""
		}
		a.rep.Subscriptions = append(a.rep.Subscriptions, row)
	}
	if len(airports) == 0 {
		return a.subscriptionEntry(airports)
	}
	return airports
}

// subscriptionEntry (v2.0.0): a config without an http proxy provider (the
// OpenClash subscription download expands the nodes inline) adopts the
// OpenClash subscription entry whose name is the config file name.
func (a *adoptCtx) subscriptionEntry(airports []adAirport) []adAirport {
	name := strings.TrimSuffix(strings.TrimSuffix(path.Base(a.in.UCI["config_path"]), ".yaml"), ".yml")
	url := a.in.Subscriptions[name]
	if name == "" || name == "." || !strings.HasPrefix(url, "https://") || strings.ContainsAny(url, " \t\r\n|") {
		return airports
	}
	id := uniqueAdoptID(name, "sub", a.used, 16)
	a.creds = append(a.creds, intent.NewCred{Ref: id + "_url", Cred: vault.Cred{Type: vault.TypeURL, Value: url}})
	a.rep.Subscriptions = append(a.rep.Subscriptions, adSub{Name: name, Src: srcHash(url), Status: "carry", Reason: "subscription_entry", ID: id, Role: "standard", Priority: 1})
	return append(airports, adAirport{id, "standard", 1, id + "_url", truncLabel(name)})
}

// firstProvider is the provider behind the first provider-scoped group.
func (a *adoptCtx) firstProvider() string {
	for _, n := range a.order {
		g := a.groups[n]
		if use, _ := strList(get(g, "use")); len(use) == 1 && scalar(get(g, "filter")) != "" {
			return use[0]
		}
	}
	return ""
}

// ruleSets: every rule provider referenced by a RULE-SET rule is carried as
// a v4 rule set (URL into the vault); unreferenced ones are reported unused,
// runtime-injected ones are not adopted.
func (a *adoptCtx) ruleSets() ([]adRuleSet, map[string]string) {
	refd := map[string]bool{}
	rules, _ := strList(get(a.root, "rules"))
	for _, r := range rules {
		if f := strings.Split(r, ","); f[0] == "RULE-SET" && len(f) >= 3 {
			refd[strings.TrimSpace(f[1])] = true
		}
	}
	ids := map[string]string{}
	var sets []adRuleSet
	used := map[string]bool{}
	if rp := get(a.root, "rule-providers"); rp != nil && rp.Kind == policy.YMap {
		for _, name := range rp.Keys {
			p := get(rp, name)
			url := scalar(get(p, "url"))
			row := adSet{Name: name, Behavior: scalar(get(p, "behavior")), Format: scalar(get(p, "format")), Type: scalar(get(p, "type")),
				Interval: atoiOr(scalar(get(p, "interval")), 0), Src: srcHash(url), Builtin: builtinEquivalent(name)}
			if row.Format == "" {
				row.Format = "yaml"
			}
			switch {
			case !refd[name]:
				row.Status = "unused"
			case row.Type != "http" || !strings.HasPrefix(url, "https://") || !inSet(row.Behavior, intent.RuleSetBehaviors) || !inSet(row.Format, intent.RuleSetFormats):
				row.Status = "drop"
				a.drop("rule_set:"+name, "rule_set", DropSignoff, "unsupported_provider", 1)
			default:
				id := uniqueAdoptID(name, "rs", used, 29)
				s := adRuleSet{ID: id, Behavior: row.Behavior, Format: row.Format, URL: url}
				if !intent.PublicRuleSetURL(url) { // v2.1.0: only private / tokenized sets go to the vault
					s.URL, s.Ref = "", "rs_"+id
					a.creds = append(a.creds, intent.NewCred{Ref: s.Ref, Cred: vault.Cred{Type: vault.TypeURL, Value: url}})
				}
				if row.Interval >= 3600 && row.Interval <= 604800 {
					s.Interval = row.Interval
				}
				sets = append(sets, s)
				ids[name] = id
				row.Status, row.ID = "carry", id
			}
			a.rep.RuleSets = append(a.rep.RuleSets, row)
		}
	}
	if run, err := policy.ParseBoundedYAML(a.in.Running, policy.MaxRuntimePolicyBytes, 0); err == nil && len(a.in.Running) > 0 {
		have := get(a.root, "rule-providers")
		if rp := get(run, "rule-providers"); rp != nil && rp.Kind == policy.YMap {
			for _, n := range rp.Keys {
				if get(have, n) == nil {
					a.rep.RuleSets = append(a.rep.RuleSets, adSet{Name: n, Status: "injected"})
				}
			}
		}
	}
	return sets, ids
}

// rules walks the rule list in source order.
func (a *adoptCtx) rules(ids map[string]string) ([]adCustom, bool) {
	rules, _ := strList(get(a.root, "rules"))
	custom := []adCustom{}
	findProc := false
	for i, r := range rules {
		f := strings.Split(r, ",")
		for k := range f {
			f[k] = strings.TrimSpace(f[k])
		}
		row := adRule{Pos: i + 1, Type: f[0], Status: "drop"}
		pos := "rule:" + strconv.Itoa(i+1)
		if f[0] == "MATCH" && len(f) > 1 {
			row.Target, row.Status = f[1], "builtin"
			a.rep.Rules = append(a.rep.Rules, row)
			continue
		}
		if len(f) < 3 {
			row.Reason = "malformed"
			a.drop(pos, "rule", DropSignoff, row.Reason, 1)
			a.rep.Rules = append(a.rep.Rules, row)
			continue
		}
		typ, val := f[0], f[1]
		row.Match, row.Target = valueClass(typ, val), f[2]
		row.NoResolve = len(f) > 3 && f[3] == "no-resolve"
		tgt, approx := a.mapTarget(f[2])
		if typ == "RULE-SET" {
			val = ids[f[1]]
		}
		switch {
		case typ == "RULE-SET" && val == "":
			row.Reason = "rule_set_dropped"
		case strings.Contains(adoptBuiltin, "|"+typ+","+f[1]+","+tgt+"|") || tgt == "DIRECT" && strings.Contains(adoptBuiltinDirect, "|"+typ+","+strings.ToLower(f[1])+"|"):
			row.V4, row.Status = tgt, "builtin"
		case tgt == "":
			row.Reason = "unmapped_target"
		case !inSet(typ, intent.RuleTypes):
			row.Reason = "unsupported_type"
		default:
			cr := adCustom{typ, val, tgt, row.NoResolve && (typ == "RULE-SET" || typ == "IP-CIDR" || typ == "IP-CIDR6" || typ == "GEOIP")}
			findProc = findProc || typ == "PROCESS-NAME"
			custom = append(custom, cr)
			row.V4, row.Status = tgt, "carry"
			if approx {
				row.Status = "approx"
			}
		}
		if row.Reason != "" {
			a.drop(pos, "rule", DropSignoff, row.Reason, 1)
		}
		a.rep.Rules = append(a.rep.Rules, row)
	}
	return custom, findProc
}

// mapTarget maps a source policy name to a v4 custom rule target.
func (a *adoptCtx) mapTarget(name string) (string, bool) {
	if t := businessTarget(name); t != "" {
		return t, name == "REJECT-DROP"
	}
	if strings.HasPrefix(name, "流媒体-") {
		return "STREAM", true
	}
	if a.groups[name] == nil || (a.reachesSelf(name, map[string]bool{}) && (a.sh == nil || a.selfBlocked())) {
		return "", false
	}
	return a.groupMeaning(name), true
}

// groupKeywords map common community group names (ACL4SSR / subconverter
// style, English and Chinese) to business targets; first match wins.
var groupKeywords = [...][2]string{{"奈飞", "NETFLIX"}, {"netflix", "NETFLIX"}, {"油管", "YOUTUBE"}, {"youtube", "YOUTUBE"},
	{"流媒体", "STREAM"}, {"stream", "STREAM"}, {"openai", "AI"}, {"chatgpt", "AI"}, {"人工智能", "AI"}}

// groupMeaning classifies a source group used as a rule target: a business
// keyword in its name, else the default member of a select group (DIRECT /
// REJECT, or a group defaulting to one), else a 直连 / 拦截 name, else PROXY.
func (a *adoptCtx) groupMeaning(name string) string {
	low := strings.ToLower(name)
	for _, k := range groupKeywords {
		if strings.Contains(low, k[0]) {
			return k[1]
		}
	}
	if t := a.defaultMember(name, 0); t != "" {
		return t
	}
	switch {
	case strings.Contains(name, "直连") || strings.Contains(low, "direct"):
		return "DIRECT"
	case strings.Contains(name, "拦截") || strings.Contains(name, "广告") || strings.Contains(low, "reject") || strings.Contains(low, "adblock"):
		return "REJECT"
	}
	return "PROXY"
}

// defaultMember follows the first member of a select group (bounded depth) and
// returns DIRECT / REJECT when that is where it lands.
func (a *adoptCtx) defaultMember(name string, depth int) string {
	g := a.groups[name]
	if g == nil || depth > 4 || scalar(get(g, "type")) != "select" {
		return ""
	}
	px, _ := strList(get(g, "proxies"))
	if len(px) == 0 {
		return ""
	}
	switch px[0] {
	case "DIRECT":
		return "DIRECT"
	case "REJECT", "REJECT-DROP":
		return "REJECT"
	}
	return a.defaultMember(px[0], depth+1)
}

// reachesSelf reports a group that (transitively) uses a self-hosted provider.
func (a *adoptCtx) reachesSelf(name string, seen map[string]bool) bool {
	g := a.groups[name]
	if g == nil || seen[name] {
		return false
	}
	seen[name] = true
	use, _ := strList(get(g, "use"))
	for _, u := range use {
		if a.selfPPs[u] {
			return true
		}
	}
	px, _ := strList(get(g, "proxies"))
	for _, p := range px {
		if a.reachesSelf(p, seen) {
			return true
		}
	}
	return false
}

// groupMap reports every source group and its v4 counterpart.
func (a *adoptCtx) groupMap() {
	nd := 0
	for _, n := range a.order {
		g := a.groups[n]
		use, _ := strList(get(g, "use"))
		px, _ := strList(get(g, "proxies"))
		row := adGroup{Name: n, Type: scalar(get(g, "type")), Members: len(px), Providers: len(use), Status: "approx"}
		switch t := businessTarget(n); {
		case t != "" && t != "DIRECT" && t != "REJECT":
			row.V4, row.Status = customTargets[t], "carry"
		case strings.HasPrefix(n, "流媒体-"):
			row.V4 = gStream
		case n == gNoMatch:
			row.V4, row.Status = gNoMatch, "carry"
		case a.reachesSelf(n, map[string]bool{}) && a.sh != nil && len(a.sh.nodes) > 0 && !a.selfBlocked():
			row.V4 = poolGroupPrefix + "land"
		case a.reachesSelf(n, map[string]bool{}):
			row.Status, row.Reason = "drop", "self_hosted_nodes"
			nd++
		case len(use) > 0 || regionOf(n) != "":
			row.V4 = "region"
		case strings.HasPrefix(n, "前置"):
			row.V4 = gStd + " / " + gLow
		default:
			row.V4 = gGlobal
		}
		a.rep.Groups = append(a.rep.Groups, row)
	}
	if nd > 0 {
		a.drop("groups", "group", DropSignoff, "self_hosted_groups", nd)
	}
}

func regionOf(name string) string {
	for _, r := range regionTable {
		if strings.HasPrefix(name, r.code+"-") || strings.Contains(name, regionZH(r.code)) || codeWord(name, r.code) {
			return r.code
		}
	}
	return ""
}

// codeWord: the region code as a separate upper-case token ("US 01", "[HK] x").
func codeWord(name, code string) bool {
	for i := strings.Index(name, code); i >= 0; {
		end := i + len(code)
		before := i == 0 || !isAlnum(name[i-1])
		after := end == len(name) || !isAlnum(name[end])
		if before && after {
			return true
		}
		j := strings.Index(name[end:], code)
		if j < 0 {
			break
		}
		i = end + j
	}
	return false
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func regionZH(code string) string {
	const t = "HK香港|TW台湾|JP日本|SG新加坡|US美国|KR韩国|GB英国|DE德国"
	for _, e := range strings.Split(t, "|") {
		if strings.HasPrefix(e, code) {
			return e[2:]
		}
	}
	return "\x00"
}

// listeners: inbound listeners are re-created in the console after cutover.
func (a *adoptCtx) listeners() {
	items, _ := seqOrEmpty(get(a.root, "listeners"))
	for _, l := range items {
		cls := "specific"
		if s := scalar(get(l, "listen")); s == "0.0.0.0" || s == "::" || s == "" {
			cls = "any"
		}
		a.rep.Listeners = append(a.rep.Listeners, adListener{scalar(get(l, "type")), atoiOr(scalar(get(l, "port")), 0), cls, "drop", "recreate_after_cutover"})
	}
	if len(items) > 0 {
		a.drop("listeners", "listener", DropSignoff, "recreate_after_cutover", len(items))
	}
}

// valueClass is the redacted form of a rule value.
func valueClass(typ, v string) string {
	switch typ {
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD":
		return "domain(len " + strconv.Itoa(len(v)) + ")"
	case "IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR":
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return "cidr/?"
		}
		a := p.Addr()
		if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a) {
			return "private cidr/" + strconv.Itoa(p.Bits())
		}
		return "cidr/" + strconv.Itoa(p.Bits())
	case "DST-PORT", "GEOSITE", "GEOIP", "PROCESS-NAME", "RULE-SET":
		return v
	}
	return "value(len " + strconv.Itoa(len(v)) + ")"
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// builtinEquivalent names the v4 built-in rule set that covers a source
// provider (informational: the source set is still carried).
func builtinEquivalent(name string) string {
	for _, m := range [...][2]string{{"apple", "apple_domain"}, {"microsoft", "microsoft_domain"}, {"lan", "private_domain"},
		{"reject", "ads_domain"}, {"ai", "openai_domain+anthropic_domain"}, {"cn", "cn_domain"}} {
		if strings.HasPrefix(name, m[0]) {
			return m[1]
		}
	}
	return ""
}

func uniqueAdoptID(name, fallback string, used map[string]bool, max int) string {
	var b strings.Builder
	us := false
	for _, r := range strings.ToLower(name) {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
		if ok {
			b.WriteRune(r)
		} else if !us {
			b.WriteByte('_')
		}
		us = !ok
	}
	id := strings.Trim(b.String(), "_")
	if id == "" || id[0] < 'a' || id[0] > 'z' {
		id = fallback + "_" + id
	}
	if len(id) > max {
		id = strings.TrimRight(id[:max], "_")
	}
	base := id
	for n := 2; used[id]; n++ {
		s := strconv.Itoa(n)
		id = base[:min(len(base), max-len(s))] + s
	}
	used[id] = true
	return id
}

func truncLabel(s string) string {
	r := []rune(s)
	if len(r) > 32 {
		r = r[:32]
	}
	return string(r)
}

func atoiOr(s string, d int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	return d
}

func inSet(s string, set []string) bool {
	for _, x := range set {
		if x == s {
			return true
		}
	}
	return false
}
