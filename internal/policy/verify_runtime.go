package policy

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// verify-runtime-policy: 1:1 port of the Ruby drift checker in homenet:1978-2482.
// Arguments (Ruby ARGV order): rendered runtime oc_dir sec_dir landing_file
// smart cn_v4 cn_v6 cn_src, plus optional expected_pid expected_ticks
// expected_cfg for the cross-phase identity re-check the bash wrapper performs.
// Drift is reported on stderr as the wrapper's warn line and exit code 1;
// a clean run is silent with exit 0.

// driftCtx carries the parsed documents and the ordered drift field list.
// Each check method appends fields in exactly the Ruby evaluation order.
type driftCtx struct {
	ren, run   map[string]any
	ocDirClean string
	secDir     string
	landPath   string
	smartOK    bool
	cnBypass   bool
	cnSrc      string
	drifted    []string
}

func (d *driftCtx) add(field string) { d.drifted = append(d.drifted, field) }

func cmdVerifyRuntimePolicy(args []string) Result {
	if len(args) < 9 || len(args) > 12 {
		return Result{ErrText: "[verify-runtime-policy][ERR] 参数错误\n", Code: 1}
	}
	renPath, runPath := args[0], args[1]
	d := &driftCtx{
		ocDirClean: strings.TrimRight(args[2], "/"),
		secDir:     args[3],
		landPath:   args[4],
		smartOK:    args[5] == "1",
		cnBypass:   args[6] == "1" || args[7] == "1",
		cnSrc:      args[8],
	}
	for _, p := range []string{renPath, runPath} {
		if !regularReadable(p) {
			return driftFail("runtime_config_unreadable")
		}
	}
	if len(args) >= 12 {
		expPID, expTicks, expCfg := args[9], args[10], args[11]
		if !allASCIIDigits(expPID) || !allASCIIDigits(expTicks) || pyRealpath(runPath) != pyRealpath(expCfg) {
			return driftFail("runtime_core_identity_changed")
		}
	}
	if res, ok := d.load(renPath, runPath); !ok {
		return res
	}

	rdns, dnsRunOK := asMap(d.run["dns"])
	edns, dnsRenOK := asMap(d.ren["dns"])
	dnsOK := dnsRunOK && dnsRenOK
	d.checkDNS(rdns, edns, dnsOK)    // (a) DNS & IPv6
	d.checkFakeIP(rdns, edns, dnsOK) // (b) Fake-IP
	d.checkHighRiskProvider()        // (b) high_risk_custom provider
	d.checkRules()                   // (b) rules
	d.checkProxyGroups()             // (c) Smart & ProxyDNS
	d.checkSniffer()                 // (d) sniffer
	d.checkManagementPlane()         // (d) management plane
	if len(d.drifted) > 0 {
		return driftFields(d.drifted)
	}
	return Result{}
}

// regularReadable mirrors File.file?(p) && File.readable?(p).
func regularReadable(p string) bool {
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// load reads and parses both documents and reports AST duplicate keys.
// ok=false carries the terminal Result.
func (d *driftCtx) load(renPath, runPath string) (Result, bool) {
	renTxt, err := os.ReadFile(renPath)
	if err != nil {
		return driftFail("runtime_config_unreadable"), false
	}
	runTxt, err := os.ReadFile(runPath)
	if err != nil {
		return driftFail("runtime_config_unreadable"), false
	}
	renNode, renErr := parseYAMLNode(renTxt)
	runNode, runErr := parseYAMLNode(runTxt)
	if renErr != nil || runErr != nil {
		return driftFail("yaml_parse_error"), false
	}
	ren, renOK := yamlNodeValue(renNode).(map[string]any)
	run, runOK := yamlNodeValue(runNode).(map[string]any)
	if !renOK || !runOK {
		return driftFail("yaml_root_invalid"), false
	}
	var dups []string
	collectASTDups(renNode, "", &dups)
	collectASTDups(runNode, "", &dups)
	if len(dups) > 0 {
		return driftFields(dups), false
	}
	d.ren, d.run = ren, run
	return Result{}, true
}

func (d *driftCtx) checkDNS(rdns, edns map[string]any, dnsOK bool) {
	if !isFalseClass(d.run["ipv6"]) {
		d.add("ipv6")
	}
	if !dnsOK {
		d.add("dns")
		return
	}
	if !isTrueClass(rdns["enable"]) {
		d.add("dns.enable")
	}
	if !isFalseClass(rdns["ipv6"]) {
		d.add("dns.ipv6")
	}
	if !isFalseClass(rdns["prefer-h3"]) {
		d.add("dns.prefer-h3")
	}
	if !isTrueClass(rdns["respect-rules"]) {
		d.add("dns.respect-rules")
	}
	if sValue(rdns["enhanced-mode"]) != "fake-ip" {
		d.add("dns.enhanced-mode")
	}
	rRange, rIsStr := rdns["fake-ip-range"].(string)
	eRange, _ := edns["fake-ip-range"].(string)
	if !rIsStr || rRange != eRange {
		d.add("dns.fake-ip-range")
	}
	for _, lk := range []string{"default-nameserver", "proxy-server-nameserver", "nameserver"} {
		if !dnsServerListOK(rdns[lk], edns[lk]) {
			d.add("dns." + lk)
		}
	}
	if v, ok := rdns["fallback"]; ok && v != nil {
		d.add("dns.fallback")
	}
	if v, ok := rdns["fallback-filter"]; ok && v != nil {
		d.add("dns.fallback-filter")
	}
	if !nameserverPolicyOK(rdns["nameserver-policy"], edns["nameserver-policy"]) {
		d.add("dns.nameserver-policy")
	}
}

// dnsServerListOK: a non-empty list of encrypted servers equal (stripped) to
// the rendered list.
func dnsServerListOK(runV, renV any) bool {
	rv, rok := asSlice(runV)
	ev, eok := asSlice(renV)
	if !rok || !eok || len(rv) == 0 {
		return false
	}
	for _, x := range rv {
		xs, xok := x.(string)
		if !xok || !encServerRe.MatchString(strings.TrimSpace(xs)) {
			return false
		}
	}
	return equalStrings(stripList(rv), stripList(ev))
}

func nameserverPolicyOK(runV, renV any) bool {
	rpol, rok := asMap(runV)
	epol, eok := asMap(renV)
	if !rok || !eok {
		return false
	}
	eKeys := sortedKeys(epol)
	if !equalStrings(sortedKeys(rpol), eKeys) {
		return false
	}
	for _, pk := range eKeys {
		ev := normPolValue(epol[pk])
		rv := normPolValue(rpol[pk])
		if len(rv) == 0 || !equalStrings(rv, ev) {
			return false
		}
		if equalStrings(ev, []string{"system"}) {
			if !equalStrings(rv, []string{"system"}) {
				return false
			}
			continue
		}
		for _, u := range rv {
			if u == "system" || strings.HasPrefix(u, "system://") || !encServerRe.MatchString(u) {
				return false
			}
		}
	}
	return true
}

func (d *driftCtx) checkFakeIP(rdns, edns map[string]any, dnsOK bool) {
	rprof, profOK := asMap(d.run["profile"])
	if !profOK || !isFalseClass(rprof["store-fake-ip"]) {
		d.add("profile.store-fake-ip")
	}
	if !dnsOK {
		return
	}
	if fmode, ok := rdns["fake-ip-filter-mode"]; ok && fmode != nil && sValue(fmode) != "blacklist" {
		d.add("dns.fake-ip-filter-mode")
	}
	rfifRaw, rfifIsArr := asSlice(rdns["fake-ip-filter"])
	efifRaw, efifIsArr := asSlice(edns["fake-ip-filter"])
	rfifOk := rfifIsArr
	if rfifIsArr {
		for _, x := range rfifRaw {
			if _, ok := x.(string); !ok {
				rfifOk = false
				break
			}
		}
	}
	switch {
	case !rfifOk || !efifIsArr:
		d.add("dns.fake-ip-filter")
	case !allIn(efifRaw, rfifRaw):
		d.add("dns.fake-ip-filter.missing_managed")
	default:
		allowed := d.collectAllowedHosts()
		d.checkFakeIPExtras(stringSetDiff(stripList(rfifRaw), stripList(efifRaw)), allowed)
	}
}

// hostSet mirrors the Ruby allowed_hosts accumulator.
type hostSet map[string]bool

func (h hostSet) add(v any) {
	s := strings.ToLower(strings.TrimSpace(sValue(v)))
	if s == "" || strings.ContainsAny(s, "*?+,") {
		return
	}
	unb := s
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		unb = s[1 : len(s)-1]
	}
	if parseIPv4(unb) != nil || parseIPv6(unb) != nil {
		return
	}
	h[s] = true
}

func (h hostSet) addProxyServers(doc map[string]any) {
	if proxies, ok := asSlice(doc["proxies"]); ok {
		for _, px := range proxies {
			if pm, ok := asMap(px); ok {
				h.add(pm["server"])
			}
		}
	}
}

func (h hostSet) addProviderURLHosts(doc map[string]any) {
	for _, pk := range []string{"proxy-providers", "rule-providers"} {
		provs, ok := asMap(doc[pk])
		if !ok {
			continue
		}
		for _, pv := range provs {
			pm, ok := asMap(pv)
			if !ok {
				continue
			}
			us, ok := pm["url"].(string)
			if !ok {
				continue
			}
			if uh := extractURLHost(us); uh != "" {
				h.add(uh)
			}
		}
	}
}

// collectAllowedHosts gathers proxy servers and provider URL hosts from both
// documents, servers from landing / upstream subscription caches, and the router hostname.
func (d *driftCtx) collectAllowedHosts() hostSet {
	h := hostSet{}
	for _, doc := range []map[string]any{d.ren, d.run} {
		h.addProxyServers(doc)
		h.addProviderURLHosts(doc)
	}
	for _, cf := range d.subscriptionCacheFiles() {
		st, err := os.Stat(cf)
		if err != nil || st.Size() > 10*1024*1024 {
			continue
		}
		raw, err := os.ReadFile(cf)
		if err != nil {
			continue
		}
		node, err := ParseRuntimePolicyWithLimit(raw, 10<<20)
		if err != nil {
			continue
		}
		if sub, ok := yamlNodeValue(node).(map[string]any); ok {
			h.addProxyServers(sub)
		}
	}
	hn := ""
	if raw, err := os.ReadFile("/proc/sys/kernel/hostname"); err == nil {
		hn = strings.ToLower(strings.TrimSpace(string(raw)))
	} else {
		hn = strings.ToLower(strings.TrimSpace(os.Getenv("HOSTNAME")))
	}
	if hn != "" {
		h.add(hn)
	}
	return h
}

// subscriptionCacheFiles lists the landing file and sorted airport_*.yaml
// caches that are regular, non-symlink files.
func (d *driftCtx) subscriptionCacheFiles() []string {
	var cand []string
	if d.landPath != "" {
		if st, err := os.Lstat(d.landPath); err == nil && st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0 {
			cand = append(cand, d.landPath)
		}
	}
	if d.secDir == "" {
		return cand
	}
	if st, err := os.Stat(d.secDir); err != nil || !st.IsDir() {
		return cand
	}
	names, _ := filepath.Glob(filepath.Join(d.secDir, "airport_*.yaml"))
	sort.Strings(names)
	for _, af := range names {
		if st, err := os.Lstat(af); err == nil && st.Mode().IsRegular() && st.Mode()&os.ModeSymlink == 0 {
			cand = append(cand, af)
		}
	}
	return cand
}

// checkFakeIPExtras validates runtime-only fake-ip-filter entries.
func (d *driftCtx) checkFakeIPExtras(extra []string, allowed hostSet) {
	cnRuleAllowed := ""
	if d.cnBypass {
		if d.cnSrc == "geosite" {
			cnRuleAllowed = "geosite:cn"
		} else {
			cnRuleAllowed = "rule-set:oc-cn-domain"
		}
	}
	for _, entry := range extra {
		s := strings.TrimSpace(entry)
		if d.cnBypass && s == cnRuleAllowed {
			if s == "rule-set:oc-cn-domain" {
				rp, ok := asMap(d.run["rule-providers"])
				if !ok {
					d.add("dns.fake-ip-filter.oc_cn_provider_missing")
				} else if _, ok := asMap(rp["oc-cn-domain"]); !ok {
					d.add("dns.fake-ip-filter.oc_cn_provider_missing")
				}
			}
			continue
		}
		if s == "" || wildcardSpaceRe.MatchString(s) || strings.HasPrefix(s, "geosite:") || strings.HasPrefix(s, "rule-set:") {
			d.add("dns.fake-ip-filter.wildcard_expansion")
			return
		}
		if !allowed[strings.ToLower(s)] {
			d.add("dns.fake-ip-filter.unauthorized")
			return
		}
	}
}

func (d *driftCtx) checkHighRiskProvider() {
	rrp, _ := digMap(d.run, "rule-providers", "high_risk_custom")
	erp, _ := digMap(d.ren, "rule-providers", "high_risk_custom")
	if rrp == nil || erp == nil ||
		sValue(rrp["type"]) != sValue(erp["type"]) ||
		sValue(rrp["behavior"]) != sValue(erp["behavior"]) ||
		normRPPath(sValue(rrp["path"]), d.ocDirClean) != normRPPath(sValue(erp["path"]), d.ocDirClean) {
		d.add("rule-providers.high_risk_custom")
	}
}

func (d *driftCtx) checkRules() {
	rrules, rIsArr := asSlice(d.run["rules"])
	erules, eIsArr := asSlice(d.ren["rules"])
	rulesOK := rIsArr && eIsArr
	if rulesOK {
		for _, r := range rrules {
			if _, ok := r.(string); !ok {
				rulesOK = false
				break
			}
		}
	}
	if !rulesOK {
		d.add("rules")
		return
	}
	ers := toStrings(erules)
	rrs := toStrings(rrules)
	hrIdx := -1
	for i, r := range ers {
		if strings.HasPrefix(r, "RULE-SET,high_risk_custom,") {
			hrIdx = i
			break
		}
	}
	if hrIdx < 0 || len(rrs) < len(ers) || !equalStrings(rrs[:hrIdx+1], ers[:hrIdx+1]) {
		d.add("rules.order_or_preemption")
		return
	}
	if !rulesTailInOrder(rrs, ers, hrIdx+1) {
		d.add("rules.tail_missing")
	}
	lastEqual := len(rrs) > 0 && len(ers) > 0 && rrs[len(rrs)-1] == ers[len(ers)-1]
	if len(rrs) == 0 && len(ers) == 0 {
		lastEqual = true
	}
	if !lastEqual {
		d.add("rules.final_match")
	}
}

// rulesTailInOrder reports whether every rendered rule after the high-risk
// anchor appears in the runtime list as an ordered subsequence.
func rulesTailInOrder(rrs, ers []string, tailIdx int) bool {
	rPos := tailIdx
	for _, er := range ers[tailIdx:] {
		found := -1
		for i := rPos; i < len(rrs); i++ {
			if rrs[i] == er {
				found = i - rPos
				break
			}
		}
		if found < 0 {
			return false
		}
		rPos += found + 1
	}
	return true
}

func (d *driftCtx) checkProxyGroups() {
	rpgs, rokPG := asSlice(d.run["proxy-groups"])
	epgs, eokPG := asSlice(d.ren["proxy-groups"])
	if !rokPG || !eokPG || !allNamedGroups(rpgs) {
		d.add("proxy-groups")
		return
	}
	rmap, dupG := indexRuntimeGroups(rpgs)
	if dupG {
		d.add("proxy-groups.duplicate_name")
		return
	}
	emapOrder, emap := indexRenderedGroups(epgs)
	if field := d.compareGroups(emapOrder, emap, rmap); field != "" {
		d.add(field)
	}
	d.checkProxyDNS(rmap)
}

func allNamedGroups(groups []any) bool {
	for _, g := range groups {
		gm, ok := asMap(g)
		if !ok {
			return false
		}
		if _, ok := gm["name"].(string); !ok {
			return false
		}
	}
	return true
}

// indexRuntimeGroups maps group name -> group; dup=true on the first
// repeated name (the map is then incomplete, as in the reference).
func indexRuntimeGroups(groups []any) (map[string]map[string]any, bool) {
	rmap := map[string]map[string]any{}
	for _, g := range groups {
		gm, _ := asMap(g)
		nm := sValue(gm["name"])
		if _, seen := rmap[nm]; seen {
			return rmap, true
		}
		rmap[nm] = gm
	}
	return rmap, false
}

// indexRenderedGroups keeps first-seen order and last-wins values (Ruby
// Hash semantics) for named rendered groups.
func indexRenderedGroups(groups []any) ([]string, map[string]map[string]any) {
	order := []string{}
	emap := map[string]map[string]any{}
	for _, g := range groups {
		gm, ok := asMap(g)
		if !ok {
			continue
		}
		nm, ok := gm["name"].(string)
		if !ok {
			continue
		}
		if _, seen := emap[nm]; !seen {
			order = append(order, nm)
		}
		emap[nm] = gm
	}
	return order, emap
}

// compareGroups returns the first group drift field ("" when none).
func (d *driftCtx) compareGroups(order []string, emap, rmap map[string]map[string]any) string {
	for _, gname := range order {
		eg := emap[gname]
		rg, ok := rmap[gname]
		if !ok {
			return "proxy-groups.missing"
		}
		etype := sValue(eg["type"])
		rtype := sValue(rg["type"])
		smartRewriteOK := d.smartOK && !strings.Contains(gname, "自建直连") && !strings.Contains(gname, "自建中转")
		typeOK := rtype == etype || (smartRewriteOK && rtype == "smart" &&
			(etype == "url-test" || etype == "load-balance" || etype == "fallback"))
		if !typeOK {
			return "proxy-groups.type"
		}
		if sValue(eg["filter"]) != sValue(rg["filter"]) {
			return "proxy-groups.filter"
		}
		if !equalStrings(listToStrings(eg["proxies"]), listToStrings(rg["proxies"])) ||
			!equalStrings(listToStrings(eg["use"]), listToStrings(rg["use"])) {
			return "proxy-groups.members"
		}
	}
	return ""
}

func (d *driftCtx) checkProxyDNS(rmap map[string]map[string]any) {
	pdns, ok := rmap["ProxyDNS"]
	if !ok {
		d.add("proxy-groups.ProxyDNS_missing")
		return
	}
	if !(sValue(pdns["type"]) == "fallback" || (d.smartOK && sValue(pdns["type"]) == "smart")) {
		d.add("proxy-groups.ProxyDNS_type")
		return
	}
	w := &proxyDNSWalk{d: d, rmap: rmap, staticProxies: map[string]bool{}, definedProviders: map[string]bool{},
		visiting: map[string]bool{}, visited: map[string]bool{}}
	if proxies, ok := asSlice(d.run["proxies"]); ok {
		for _, x := range proxies {
			if xm, ok := asMap(x); ok {
				if nm, ok := xm["name"].(string); ok {
					w.staticProxies[nm] = true
				}
			}
		}
	}
	if pp, ok := asMap(d.run["proxy-providers"]); ok {
		for k := range pp {
			w.definedProviders[k] = true
		}
	}
	w.dfs("ProxyDNS")
	if !w.hasExit {
		d.add("proxy-groups.ProxyDNS_no_exit")
	}
}

var proxyDNSBuiltins = map[string]bool{"DIRECT": true, "REJECT": true, "REJECT-DROP": true, "PASS": true, "COMPATIBLE": true}

// proxyDNSWalk is the recursive ProxyDNS reachability DFS state.
type proxyDNSWalk struct {
	d                 *driftCtx
	rmap              map[string]map[string]any
	staticProxies     map[string]bool
	definedProviders  map[string]bool
	visiting, visited map[string]bool
	hasExit           bool
}

func (w *proxyDNSWalk) dfs(gname string) {
	if w.visited[gname] {
		return
	}
	if w.visiting[gname] {
		w.d.add("proxy-groups.ProxyDNS_cycle")
		return
	}
	grp, ok := w.rmap[gname]
	if !ok {
		w.d.add("proxy-groups.ProxyDNS_dangling_ref")
		return
	}
	w.visiting[gname] = true
	if use, ok := asSlice(grp["use"]); ok {
		for _, prov := range use {
			if w.definedProviders[sValue(prov)] {
				w.hasExit = true
			} else {
				w.d.add("proxy-groups.ProxyDNS_dangling_ref")
			}
		}
	}
	if members, ok := asSlice(grp["proxies"]); ok {
		for _, mem := range members {
			w.visitMember(sValue(mem))
		}
	}
	delete(w.visiting, gname)
	w.visited[gname] = true
}

func (w *proxyDNSWalk) visitMember(ms string) {
	up := strings.ToUpper(ms)
	if proxyDNSBuiltins[up] {
		if up == "DIRECT" {
			w.d.add("proxy-groups.ProxyDNS_direct_leak")
		} else if up != "REJECT" && up != "REJECT-DROP" {
			w.d.add("proxy-groups.ProxyDNS_builtin_leak")
		}
		return
	}
	if _, ok := w.rmap[ms]; ok {
		w.dfs(ms)
	} else if w.staticProxies[ms] {
		w.hasExit = true
	} else {
		w.d.add("proxy-groups.ProxyDNS_dangling_ref")
	}
}

func (d *driftCtx) checkSniffer() {
	rsnf, rokS := asMap(d.run["sniffer"])
	esnf, eokS := asMap(d.ren["sniffer"])
	if !rokS || !eokS {
		d.add("sniffer")
		return
	}
	if !isTrueClass(rsnf["enable"]) {
		d.add("sniffer.enable")
	}
	if !isTrueClass(rsnf["parse-pure-ip"]) {
		d.add("sniffer.parse-pure-ip")
	}
	if !isFalseClass(rsnf["override-destination"]) {
		d.add("sniffer.override-destination")
	}
	rskip, rokSk := asSlice(rsnf["skip-domain"])
	eskip, eokSk := asSlice(esnf["skip-domain"])
	if !rokSk || !eokSk || !allIn(eskip, rskip) {
		d.add("sniffer.skip-domain")
	}
}

func (d *driftCtx) checkManagementPlane() {
	run := d.run
	if mp, ok := asIntValue(run["mixed-port"]); !ok || mp < 1 || mp > 65535 {
		d.add("mixed-port")
	}
	if ba, ok := run["bind-address"]; ok && ba != nil {
		if cls, _ := classifyHost(strings.TrimSpace(sValue(ba))); cls != "wildcard" && cls != "loopback" && cls != "private" {
			d.add("bind-address")
		}
	}
	if field := externalControllerDrift(run); field != "" {
		d.add(field)
	}
	if rauth, ok := run["authentication"]; ok && rauth != nil && !authenticationOK(rauth) {
		d.add("authentication")
	}
}

// externalControllerDrift returns the controller/secret drift field or "".
func externalControllerDrift(run map[string]any) string {
	ec := strings.TrimSpace(sValue(run["external-controller"]))
	if ec == "" || !strings.Contains(ec, ":") {
		return "external-controller"
	}
	eidx := strings.LastIndexByte(ec, ':')
	ehost := ec[:eidx]
	eportS := ec[eidx+1:]
	if !allASCIIDigits(eportS) {
		return "external-controller.port"
	}
	if p, _ := strconv.Atoi(eportS); p < 1 || p > 65535 {
		return "external-controller.port"
	}
	cls, _ := classifyHost(ehost)
	if cls == "wildcard" {
		rsec := strings.TrimSpace(sValue(run["secret"]))
		if len(rsec) < 8 || strings.Contains(rsec, "<INPUT_") || strings.ContainsAny(rsec, "\n\r") {
			return "secret"
		}
		return ""
	}
	if cls != "loopback" && cls != "private" {
		return "external-controller.host"
	}
	return ""
}

func authenticationOK(rauth any) bool {
	arr, isArr := asSlice(rauth)
	if !isArr {
		return false
	}
	for _, a := range arr {
		as, ok := a.(string)
		if !ok || !strings.Contains(as, ":") {
			return false
		}
		parts := strings.SplitN(as, ":", 2)
		if parts[0] == "" || parts[1] == "" {
			return false
		}
	}
	return true
}
