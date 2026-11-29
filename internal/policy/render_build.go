package policy

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Helpers of BuildRenderedOutputs (1:1 port of _build_rendered_outputs).
// Validation helpers return errors in the exact Python accumulation order.

type renderBackup struct{ Name, URL string }

// renderInputs holds the validated scalar inputs of one render.
type renderInputs struct {
	ctrlSecret, ctrlBind, proxyBind, subPrimary string
	backups                                     []renderBackup
	gistLandingURL                              string
	useGistLanding                              bool
}

// validateRenderInputs validates everything before the vps_nodes loop.
func validateRenderInputs(data *Secrets) (renderInputs, []string) {
	var errs []string
	in := renderInputs{ctrlSecret: data.ControllerSecret}
	if IsPlaceholder(in.ctrlSecret) {
		errs = append(errs, "controller_secret 未填写（仍为空或 <INPUT_...> 占位符）")
	}
	in.ctrlBind = strings.TrimSpace(data.ControllerBind)
	if in.ctrlBind == "" {
		in.ctrlBind = "127.0.0.1:9090"
	}
	if ok, msg := ValidateBindAddr(in.ctrlBind, true); !ok {
		errs = append(errs, "controller_bind 校验失败: "+msg)
	}
	in.proxyBind = strings.TrimSpace(data.ProxyBind)
	if in.proxyBind == "" {
		in.proxyBind = "127.0.0.1"
	}
	if ok, msg := ValidateBindAddr(in.proxyBind, false); !ok {
		errs = append(errs, "proxy_bind 校验失败: "+msg)
	}
	in.subPrimary = data.SubPrimary
	if IsPlaceholder(in.subPrimary) {
		errs = append(errs, "subscriptions.primary 未填写")
	} else if !strings.HasPrefix(in.subPrimary, "https://") || pyHasSpace(in.subPrimary) {
		errs = append(errs, "subscriptions.primary 必须为合法 https:// URL")
	}
	var berrs []string
	in.backups, berrs = validateBackupSubs(data.SubBackups)
	errs = append(errs, berrs...)

	in.gistLandingURL = pyStrip(data.GistLandingURL)
	in.useGistLanding = in.gistLandingURL != "" && !IsPlaceholder(in.gistLandingURL) &&
		!strings.Contains(in.gistLandingURL, "<USER>") && !strings.Contains(in.gistLandingURL, "<GIST_ID>")
	if in.useGistLanding {
		if ok, msg := ValidateGitHubURL(in.gistLandingURL); !ok {
			errs = append(errs, "gist_landing_url 校验失败: "+msg)
		}
	}
	if len(data.VPSNodes) == 0 && !in.useGistLanding {
		errs = append(errs, "vps_nodes 为空，至少需要配置 1 个自建 Reality 节点（或配置 gist_landing_url）")
	}
	return in, errs
}

func validateBackupSubs(items []KV) ([]renderBackup, []string) {
	var errs []string
	var valid []renderBackup
	seen := map[string]bool{}
	for bidx, bitem := range items {
		bname := pyStrip(bitem["name"])
		burl := pyStrip(bitem["url"])
		if bname == "" || !backupNameRe.MatchString(bname) {
			shown := bname
			if shown == "" {
				shown = "(empty)"
			}
			errs = append(errs, fmt.Sprintf("subscriptions.backups[%d].name 非法（仅允许字母/数字/下划线）: %s", bidx, shown))
		} else if strings.ToLower(bname) == "primary" {
			errs = append(errs, fmt.Sprintf("subscriptions.backups[%d].name 禁止与 primary 冲突", bidx))
		} else if seen[strings.ToLower(bname)] {
			errs = append(errs, fmt.Sprintf("subscriptions.backups[%d].name 检测到重复备用机场名: %s", bidx, bname))
		} else {
			seen[strings.ToLower(bname)] = true
		}
		if IsPlaceholder(burl) {
			errs = append(errs, fmt.Sprintf("subscriptions.backups[%d].url 未填写或含占位符", bidx))
		} else if !strings.HasPrefix(burl, "https://") || pyHasSpace(burl) {
			errs = append(errs, fmt.Sprintf("subscriptions.backups[%d].url 必须为合法 https:// URL", bidx))
		} else {
			valid = append(valid, renderBackup{Name: bname, URL: burl})
		}
	}
	return valid, errs
}

// proxyEntries is the rendered landing proxy list plus derived names.
type proxyEntries struct {
	lines                   []string
	names                   []string
	directNames, relayNames []string
}

func renderProxyEntries(nodes []Node) (proxyEntries, []string) {
	var out proxyEntries
	var errs []string
	seen := map[string]bool{}
	for idx, node := range nodes {
		directName, relayName := DeriveNodeNames(idx, node)
		for _, pname := range []string{directName, relayName} {
			if seen[pname] {
				errs = append(errs, "检测到重名节点: "+pname)
			}
			seen[pname] = true
			out.names = append(out.names, pname)
		}
		out.directNames = append(out.directNames, directName)
		out.relayNames = append(out.relayNames, relayName)

		proto, perr := resolveNodeType(node, idx)
		if perr != nil {
			errs = append(errs, perr.Error())
			continue
		}
		relayGroup := ResolveRelayGroup(node)
		var lines, nerrs []string
		if proto == "vless" {
			lines, nerrs = renderVLESSNode(idx, node, directName, relayName, relayGroup)
		} else {
			lines, nerrs = renderAnyTLSNode(idx, node, directName, relayName, relayGroup)
		}
		errs = append(errs, nerrs...)
		out.lines = append(out.lines, lines...)
	}
	return out, errs
}

// vlessFields are the stripped VLESS node fields used for rendering.
type vlessFields struct {
	server, sni, uuid, pub, sid string
	port                        int
}

func validateVLESSNode(idx int, node Node) (vlessFields, []string) {
	var errs []string
	for _, field := range []string{"server", "port", "uuid", "sni", "public_key", "short_id"} {
		if IsPlaceholder(nodeValue(node, field)) {
			errs = append(errs, fmt.Sprintf("vps_nodes[%d].%s 未填写", idx, field))
		}
	}
	f := vlessFields{port: 443}
	f.server = pyStrip(stringValue(node, "server"))
	if f.server != "" && !IsPlaceholder(f.server) && !ValidateHostOrDomain(f.server) {
		errs = append(errs, fmt.Sprintf("vps_nodes[%d].server 域名或 IP 格式非法: %s", idx, f.server))
	}
	f.sni = pyStrip(stringValue(node, "sni"))
	if f.sni != "" && !IsPlaceholder(f.sni) && !ValidateHostOrDomain(f.sni) {
		errs = append(errs, fmt.Sprintf("vps_nodes[%d].sni 域名格式非法: %s", idx, f.sni))
	}
	portVal := pyStrip(stringValue(node, "port"))
	if !isASCIIDigits(portVal) {
		if !IsPlaceholder(portVal) {
			errs = append(errs, fmt.Sprintf("vps_nodes[%d].port 端口超出 1..65535 范围: %s", idx, portVal))
		}
	} else if n, aerr := strconv.Atoi(portVal); aerr != nil || n < 1 || n > 65535 {
		if !IsPlaceholder(portVal) {
			errs = append(errs, fmt.Sprintf("vps_nodes[%d].port 端口超出 1..65535 范围: %s", idx, portVal))
		}
	} else {
		f.port = n
	}
	f.uuid = pyStrip(stringValue(node, "uuid"))
	if f.uuid != "" && !IsPlaceholder(f.uuid) && !uuidRe.MatchString(f.uuid) {
		errs = append(errs, fmt.Sprintf("vps_nodes[%d].uuid 不符合标准 UUID 格式", idx))
	}
	f.pub = pyStrip(stringValue(node, "public_key"))
	if f.pub != "" && !IsPlaceholder(f.pub) && !pubkeyRe.MatchString(f.pub) {
		errs = append(errs, fmt.Sprintf("vps_nodes[%d].public_key 不符合 X25519 Base64 公钥格式", idx))
	}
	f.sid = pyStrip(stringValue(node, "short_id"))
	if f.sid != "" && !IsPlaceholder(f.sid) && (!shortIDRe.MatchString(f.sid) || len(f.sid)%2 != 0) {
		errs = append(errs, fmt.Sprintf("vps_nodes[%d].short_id 必须为 2~16 位偶数长度十六进制字符串", idx))
	}
	return f, errs
}

func renderVLESSNode(idx int, node Node, directName, relayName, relayGroup string) ([]string, []string) {
	f, errs := validateVLESSNode(idx, node)
	q := pyJSONQuoteASCII
	common := []string{
		"    type: vless",
		fmt.Sprintf("    server: %s", q(f.server)),
		fmt.Sprintf("    port: %d", f.port),
		fmt.Sprintf("    uuid: %s", q(f.uuid)),
		"    network: tcp",
		"    tls: true",
		"    udp: true",
		"    flow: xtls-rprx-vision",
		fmt.Sprintf("    servername: %s", q(f.sni)),
		"    client-fingerprint: chrome",
	}
	reality := []string{
		"    reality-opts:",
		fmt.Sprintf("      public-key: %s", q(f.pub)),
		fmt.Sprintf("      short-id: %s", q(f.sid)),
		"      support-x25519mlkem768: true",
		"",
	}
	var lines []string
	lines = append(lines, fmt.Sprintf("  - name: %s", pyJSONQuote(directName)))
	lines = append(lines, common...)
	lines = append(lines, reality...)
	lines = append(lines, fmt.Sprintf("  - name: %s", pyJSONQuote(relayName)))
	lines = append(lines, common...)
	lines = append(lines, fmt.Sprintf("    dialer-proxy: %s", pyJSONQuote(relayGroup)))
	lines = append(lines, reality...)
	return lines, errs
}

// anytlsFields are the validated AnyTLS core fields.
type anytlsFields struct {
	server, password, sni string
	port                  int
}

func validateAnyTLSCore(idx int, node Node) (anytlsFields, []string) {
	var errs []string
	f := anytlsFields{port: 443}
	if s, isStr := node["server"].(string); isStr {
		f.server = pyStrip(s)
	}
	if IsPlaceholder(f.server) {
		errs = append(errs, fmt.Sprintf("vps_nodes[%d].server 未填写", idx))
	} else if !ValidateHostOrDomain(f.server) {
		errs = append(errs, fmt.Sprintf("vps_nodes[%d].server 域名或 IP 格式非法: %s", idx, f.server))
	}
	portRaw := nodeValue(node, "port")
	if IsPlaceholder(portRaw) || portRaw == "" {
		errs = append(errs, fmt.Sprintf("vps_nodes[%d].port 未填写", idx))
	} else {
		portStr, _ := portRaw.(string)
		n := 0
		if isPositiveDigits(portStr) && len(portStr) <= 5 {
			n, _ = parseASCIIToInt(portStr)
		}
		if n < 1 || n > 65535 {
			errs = append(errs, fmt.Sprintf("vps_nodes[%d].port 端口必须为 1..65535 整数: %s", idx, pyStr(portRaw)))
		} else {
			f.port = n
		}
	}
	pwStr, pwIsStr := nodeValue(node, "password").(string)
	if !pwIsStr || pwStr == "" || IsPlaceholder(pwStr) {
		errs = append(errs, fmt.Sprintf("vps_nodes[%d].password 未填写", idx))
	} else if pyStrip(pwStr) == "" {
		errs = append(errs, fmt.Sprintf("vps_nodes[%d].password 不能为空白字符串", idx))
	} else if strings.ContainsAny(pwStr, "\r\n\x00") {
		errs = append(errs, fmt.Sprintf("vps_nodes[%d].password 包含非法控制字符", idx))
	} else {
		f.password = pwStr
	}
	if s, isStr := node["sni"].(string); isStr {
		f.sni = pyStrip(s)
	}
	if IsPlaceholder(f.sni) {
		errs = append(errs, fmt.Sprintf("vps_nodes[%d].sni 未填写", idx))
	} else if pyHasSpace(f.sni) || strings.Contains(f.sni, "://") || strings.ContainsAny(f.sni, "/:") || !ValidateHostOrDomain(f.sni) {
		errs = append(errs, fmt.Sprintf("vps_nodes[%d].sni 域名格式非法: %s", idx, f.sni))
	}
	return f, errs
}

// anytlsOptionalLines validates and maps the optional AnyTLS parameters.
func anytlsOptionalLines(idx int, node Node) ([]string, []string) {
	var errs, lines []string
	if rawCfp, ok := node["client_fingerprint"]; ok {
		cfp, isStr := rawCfp.(string)
		if !isStr || cfp == "" || IsPlaceholder(cfp) || containsSpaceOrControl(cfp) {
			errs = append(errs, fmt.Sprintf("vps_nodes[%d].client_fingerprint 格式非法（不得为空、含占位符或空白/控制字符）", idx))
		} else {
			lines = append(lines, fmt.Sprintf("    client-fingerprint: %s", pyJSONQuoteASCII(cfp)))
		}
	}
	if rawScv, ok := node["skip_cert_verify"]; ok {
		if scv, isBool := rawScv.(bool); !isBool {
			errs = append(errs, fmt.Sprintf("vps_nodes[%d].skip_cert_verify 仅接受明确布尔值 true / false", idx))
		} else {
			lines = append(lines, fmt.Sprintf("    skip-cert-verify: %t", scv))
		}
	}
	for _, opt := range []struct {
		key, out, msg string
		allowZero     bool
	}{
		{"idle_session_check_interval", "idle-session-check-interval", "仅接受正整数秒", false},
		{"idle_session_timeout", "idle-session-timeout", "仅接受正整数秒", false},
		{"min_idle_session", "min-idle-session", "仅接受非负整数", true},
	} {
		v, ok := node[opt.key]
		if !ok {
			continue
		}
		parsed, okInt := ParseStrictNonNegInt(v, opt.allowZero)
		if !okInt {
			errs = append(errs, fmt.Sprintf("vps_nodes[%d].%s %s", idx, opt.key, opt.msg))
		} else {
			lines = append(lines, fmt.Sprintf("    %s: %d", opt.out, parsed))
		}
	}
	return lines, errs
}

func renderAnyTLSNode(idx int, node Node, directName, relayName, relayGroup string) ([]string, []string) {
	f, errs := validateAnyTLSCore(idx, node)
	optionalLines, oerrs := anytlsOptionalLines(idx, node)
	errs = append(errs, oerrs...)
	q := pyJSONQuoteASCII
	base := []string{
		"    type: anytls",
		fmt.Sprintf("    server: %s", q(f.server)),
		fmt.Sprintf("    port: %d", f.port),
		fmt.Sprintf("    password: %s", pyJSONQuote(f.password)),
		fmt.Sprintf("    sni: %s", q(f.sni)),
	}
	base = append(base, optionalLines...)
	var lines []string
	lines = append(lines, fmt.Sprintf("  - name: %s", pyJSONQuote(directName)))
	lines = append(lines, base...)
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("  - name: %s", pyJSONQuote(relayName)))
	lines = append(lines, base...)
	lines = append(lines, fmt.Sprintf("    dialer-proxy: %s", pyJSONQuote(relayGroup)), "")
	return lines, errs
}

// loadRenderTemplate reads the template as UTF-8 with LF line endings and
// requires the three domestic-sensitive anchors.
func loadRenderTemplate(templatePath string) (string, error) {
	rawTpl, rerr := os.ReadFile(templatePath)
	if rerr != nil {
		return "", &ValidationError{Msg: "主配置模板不存在: " + templatePath}
	}
	if !utf8.Valid(rawTpl) {
		return "", &ValidationError{Msg: "主配置模板不是合法 UTF-8 字节序列: " + templatePath}
	}
	tpl := strings.ReplaceAll(string(rawTpl), "\r\n", "\n")
	tpl = strings.ReplaceAll(tpl, "\r", "\n")
	for _, anchor := range []string{
		"  # __INJECT_DOMESTIC_SENSITIVE_RULES__",
		"    # __INJECT_DOMESTIC_SENSITIVE_FAKEIP__",
		"    # __INJECT_DOMESTIC_SENSITIVE_DNS_POLICY__",
	} {
		if !strings.Contains(tpl, anchor) {
			return "", &ValidationError{Msg: "主配置模板缺少同源敏感直连注入锚点: " + pyStrip(anchor)}
		}
	}
	return tpl, nil
}

const renderSingleSpringboard = "  - name: \"🚀 机场跳板\"\n" +
	"    type: url-test\n" +
	"    use:\n" +
	"      - airport_primary\n" +
	"    filter: \"(?i)HK|香港|SG|新加坡|JP|日本\"\n" +
	"    url: https://www.gstatic.com/generate_204\n" +
	"    interval: 300\n" +
	"    tolerance: 80\n" +
	"    lazy: false"

// injectBackupProviders adds airport_<name> providers and upgrades the single
// springboard group to the primary/backup fallback layout.
func injectBackupProviders(rendered string, backups []renderBackup) (string, error) {
	if len(backups) == 0 {
		return strings.ReplaceAll(rendered, "  # __INJECT_BACKUP_PROVIDERS__\n", ""), nil
	}
	var bp []string
	for _, b := range backups {
		bp = append(bp,
			"",
			fmt.Sprintf("  airport_%s:", b.Name),
			"    type: http",
			fmt.Sprintf("    url: %s", pyJSONQuote(b.URL)),
			fmt.Sprintf("    path: ./sec_providers/airport_%s.yaml", b.Name),
			"    interval: 86400",
			"    header:",
			"      User-Agent:",
			`        - "clash-verge/v1.7.7"`,
			"    health-check:",
			"      enable: true",
			"      url: https://www.gstatic.com/generate_204",
			"      interval: 300",
			"      lazy: false",
		)
	}
	rendered = strings.ReplaceAll(rendered, "  # __INJECT_BACKUP_PROVIDERS__", strings.Join(bp, "\n"))
	if !strings.Contains(rendered, renderSingleSpringboard) {
		return "", &ValidationError{Msg: "主配置模板中未找到标准「🚀 机场跳板」策略组块，无法升级为多订阅主备"}
	}
	return strings.Replace(rendered, renderSingleSpringboard, strings.Join(multiSubGroups(backups), "\n"), 1), nil
}

func multiSubGroups(backups []renderBackup) []string {
	groups := []string{
		"  - name: \"🚀 机场跳板\"",
		"    type: fallback",
		"    proxies:",
		"      - \"✈️ 主力机场\"",
	}
	for _, b := range backups {
		groups = append(groups, fmt.Sprintf("      - %s", pyJSONQuote("🛟 备用机场-"+b.Name)))
	}
	groups = append(groups,
		"    url: https://www.gstatic.com/generate_204",
		"    interval: 180",
		"    tolerance: 50",
		"    lazy: false",
		"",
		"  - name: \"✈️ 主力机场\"",
		"    type: url-test",
		"    use:",
		"      - airport_primary",
		"    filter: \"(?i)HK|香港|SG|新加坡|JP|日本\"",
		"    url: https://www.gstatic.com/generate_204",
		"    interval: 300",
		"    tolerance: 80",
		"    lazy: false",
	)
	for _, b := range backups {
		groups = append(groups,
			"",
			fmt.Sprintf("  - name: %s", pyJSONQuote("🛟 备用机场-"+b.Name)),
			"    type: url-test",
			"    use:",
			fmt.Sprintf("      - airport_%s", b.Name),
			"    filter: \"(?i)HK|香港|SG|新加坡|JP|日本\"",
			"    url: https://www.gstatic.com/generate_204",
			"    interval: 300",
			"    tolerance: 80",
			"    lazy: false",
		)
	}
	return groups
}

func personalDomains(data *Secrets) []string {
	var personal []string
	for _, d := range data.PersonalDomains {
		if !IsPlaceholder(d) {
			personal = append(personal, d)
		}
	}
	return personal
}

func personalDomainsBlock(personal []string) string {
	if len(personal) == 0 {
		return "    # (未配置 personal_domains)"
	}
	lines := make([]string, len(personal))
	for i, d := range personal {
		lines[i] = "    - " + pyJSONQuote(d)
	}
	return strings.Join(lines, "\n")
}

// injectDomesticSensitive fills the DIRECT rules, fake-ip filter and DoH
// nameserver-policy anchors; a policy key collision is a hard error.
func injectDomesticSensitive(rendered string, entries [][2]string) (string, error) {
	sensRules := make([]string, len(entries))
	sensFakeIP := make([]string, len(entries))
	for i, e := range entries {
		host := e[1]
		sensRules[i] = fmt.Sprintf("  - %s,%s,DIRECT", e[0], host)
		if e[0] == "DOMAIN" {
			sensFakeIP[i] = "    - " + pyJSONQuote(host)
		} else {
			sensFakeIP[i] = "    - " + pyJSONQuote("+."+host)
		}
	}
	existingDNSKeys := collectNameserverPolicyKeys(rendered)
	var sensDNSLines []string
	for _, e := range entries {
		dnsKey := e[1]
		if e[0] != "DOMAIN" {
			dnsKey = "+." + e[1]
		}
		if existingDNSKeys[dnsKey] {
			return "", &ValidationError{Msg: "nameserver-policy 键冲突或重复: " + dnsKey}
		}
		existingDNSKeys[dnsKey] = true
		sensDNSLines = append(sensDNSLines, fmt.Sprintf("    %s:", pyJSONQuote(dnsKey)))
		for _, srv := range domesticDoHDirectServers {
			sensDNSLines = append(sensDNSLines, "      - "+srv)
		}
	}
	rendered = strings.Replace(rendered, "  # __INJECT_DOMESTIC_SENSITIVE_RULES__", strings.Join(sensRules, "\n"), 1)
	rendered = strings.Replace(rendered, "    # __INJECT_DOMESTIC_SENSITIVE_FAKEIP__", strings.Join(sensFakeIP, "\n"), 1)
	rendered = strings.Replace(rendered, "    # __INJECT_DOMESTIC_SENSITIVE_DNS_POLICY__", strings.Join(sensDNSLines, "\n"), 1)
	return rendered, nil
}

const renderFileLandingBlock = "  landing_nodes:\n" +
	"    type: file\n" +
	"    path: ./sec_providers/landing_nodes.yaml\n" +
	"    health-check:\n" +
	"      enable: true\n" +
	"      url: https://www.gstatic.com/generate_204\n" +
	"      interval: 180\n" +
	"      lazy: false"

// switchLandingToGist replaces the file landing provider with an http one.
func switchLandingToGist(rendered, gistLandingURL string) (string, error) {
	httpLandingBlock := strings.Join([]string{
		"  landing_nodes:",
		"    type: http",
		fmt.Sprintf("    url: %s", pyJSONQuote(gistLandingURL)),
		"    path: ./sec_providers/landing_nodes.yaml",
		"    interval: 3600",
		"    header:",
		"      User-Agent:",
		`        - "clash-verge/v1.7.7"`,
		"    health-check:",
		"      enable: true",
		"      url: https://www.gstatic.com/generate_204",
		"      interval: 180",
		"      lazy: false",
	}, "\n")
	if !strings.Contains(rendered, renderFileLandingBlock) {
		return "", &ValidationError{Msg: "主配置模板中未找到标准 landing_nodes provider 块，无法切换为 Gist 拉取模式"}
	}
	return strings.Replace(rendered, renderFileLandingBlock, httpLandingBlock, 1), nil
}

// embedForExport produces the standalone export: inline landing proxies
// (unless gist mode), expand private high-risk rules, forbid file providers.
func embedForExport(rendered string, data *Secrets, rulesFile string, useGistLanding bool, nodeOut proxyEntries) (string, error) {
	privateRules, prerr := loadPrivateRulesForExport(data, rulesFile)
	if prerr != nil {
		return "", prerr
	}
	if !useGistLanding {
		embeddedBlock := "\n# --- 内嵌自建双模落地节点（真·独立单文件可移植导出） ---\nproxies:\n" + strings.Join(nodeOut.lines, "\n") + "\n"
		rendered = strings.Replace(rendered, "proxy-providers:", embeddedBlock+"proxy-providers:", 1)
		rendered = removeYAMLSubblock(rendered, "proxy-providers:", "landing_nodes")
		rendered = inlineLandingNodesInGroups(rendered, nodeOut.directNames, nodeOut.relayNames)
	}
	rendered = removeYAMLSubblock(rendered, "rule-providers:", "high_risk_custom")
	expanded, xerr := expandHighRiskRulesInCfg(rendered, privateRules)
	if xerr != nil {
		return "", xerr
	}
	if aerr := assertNoFileProviders(expanded); aerr != nil {
		return "", aerr
	}
	return expanded, nil
}

func assertNoLeftoverPlaceholders(rendered, landingText string) error {
	leftover := map[string]bool{}
	for _, m := range inputPlaceholderRe.FindAllString(rendered, -1) {
		leftover[m] = true
	}
	for _, m := range inputPlaceholderRe.FindAllString(landingText, -1) {
		leftover[m] = true
	}
	for _, m := range injectPlaceholderRe.FindAllString(rendered, -1) {
		leftover[m] = true
	}
	if len(leftover) > 0 {
		return &ValidationError{Msg: "渲染产物中仍存在未替换占位符: " + pySetRepr(leftover)}
	}
	return nil
}
