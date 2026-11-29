package policy

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

// RenderMeta is the Python engine's meta dict returned by
// _build_rendered_outputs and printed by --dry-run.
type RenderMeta struct {
	CtrlBind             string
	ProxyBind            string
	NodeCount            int
	DerivedNames         []string
	PersonalCount        int
	SensitiveDirectCount int
	BackupSubs           []string
}

const domesticSensitiveListName = "domestic-sensitive-direct.list"

var domesticDoHDirectServers = []string{
	"https://dns.alidns.com/dns-query#DIRECT",
	"https://doh.pub/dns-query#DIRECT",
}

var (
	uuidRe       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	pubkeyRe     = regexp.MustCompile(`^[A-Za-z0-9+/_-]{43,44}={0,2}$`)
	shortIDRe    = regexp.MustCompile(`^[0-9a-fA-F]{2,16}$`)
	backupNameRe = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
)

// ResolveSensitiveListPath picks the domestic-sensitive list. The Python
// engine resolves it next to itself; in every deployed layout that directory
// is the template directory (both live in openclash/). An explicit
// HOMENET_SENSITIVE_LIST override is honoured first, then the template dir,
// then the conventional /etc/openclash location used by the router package.
func ResolveSensitiveListPath(templatePath string) string {
	if p := os.Getenv("HOMENET_SENSITIVE_LIST"); p != "" {
		return p
	}
	var cands []string
	if templatePath != "" {
		cands = append(cands, joinDir(dirName(templatePath), domesticSensitiveListName))
	}
	// The packaged copy (blueprint §1.3: $HOMENET_SHARE_DIR/openclash, default
	// /usr/share/homenet/openclash) is the native equivalent of Python's
	// "next to secrets-engine.py": it still applies when MAIN_TPL points at a
	// template copied elsewhere.
	cands = append(cands, joinDir(joinDir(platform.ShareDir(), "openclash"), domesticSensitiveListName))
	cands = append(cands, "/etc/openclash/"+domesticSensitiveListName)
	for _, c := range cands {
		if fileIsFile(c) {
			return c
		}
	}
	if len(cands) > 0 {
		return cands[0]
	}
	return domesticSensitiveListName
}

func dirName(p string) string {
	i := strings.LastIndexAny(p, `/\`)
	if i < 0 {
		return "."
	}
	if i == 0 {
		return p[:1]
	}
	return p[:i]
}

func joinDir(dir, name string) string {
	if strings.HasSuffix(dir, "/") || strings.HasSuffix(dir, `\`) {
		return dir + name
	}
	return dir + string(os.PathSeparator) + name
}

func fileIsFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// BuildRenderedOutputs is the 1:1 port of _build_rendered_outputs.
// Phase 1 accumulates every validation error (same order as Python); phase 2
// renders the template; phase 3 rejects leftover placeholders.
func BuildRenderedOutputs(secretsPath, templatePath string, embedProxies bool, rulesFile, sensitiveListPath string) (string, string, RenderMeta, error) {
	var meta RenderMeta
	data, err := ParseSecretsYAML(secretsPath)
	if err != nil {
		return "", "", meta, err
	}
	in, errs := validateRenderInputs(data)
	nodeOut, nodeErrs := renderProxyEntries(data.VPSNodes)
	errs = append(errs, nodeErrs...)
	if !fileIsFile(templatePath) {
		errs = append(errs, "主配置模板不存在: "+templatePath)
	}
	if sensitiveListPath == "" {
		sensitiveListPath = ResolveSensitiveListPath(templatePath)
	}
	var sensitiveEntries [][2]string
	if se, lerr := loadDomesticSensitiveEntries(sensitiveListPath); lerr != nil {
		errs = append(errs, lerr.Error())
	} else {
		sensitiveEntries = se
	}
	if len(errs) > 0 {
		parts := make([]string, len(errs))
		for i, e := range errs {
			parts[i] = "  - " + e
		}
		return "", "", meta, &ValidationError{Msg: strings.Join(parts, "\n")}
	}

	rendered, err := loadRenderTemplate(templatePath)
	if err != nil {
		return "", "", meta, err
	}
	rendered = strings.ReplaceAll(rendered, `"<INPUT_DASHBOARD_SECRET>"`, pyJSONQuote(in.ctrlSecret))
	rendered = strings.ReplaceAll(rendered, `"<INPUT_CONTROLLER_BIND>"`, pyJSONQuote(in.ctrlBind))
	rendered = strings.ReplaceAll(rendered, `"<INPUT_PROXY_BIND_ADDR>"`, pyJSONQuote(in.proxyBind))
	rendered = strings.ReplaceAll(rendered, `"<INPUT_AIRPORT_SUBSCRIPTION_URL>"`, pyJSONQuote(in.subPrimary))
	if rendered, err = injectBackupProviders(rendered, in.backups); err != nil {
		return "", "", meta, err
	}
	personal := personalDomains(data)
	rendered = strings.ReplaceAll(rendered, "    # __INJECT_PERSONAL_DOMAINS__", personalDomainsBlock(personal))
	if rendered, err = injectDomesticSensitive(rendered, sensitiveEntries); err != nil {
		return "", "", meta, err
	}
	if in.useGistLanding {
		if rendered, err = switchLandingToGist(rendered, in.gistLandingURL); err != nil {
			return "", "", meta, err
		}
	}
	landingText := "# 由 homenet sync 从 secrets.yaml 自动渲染生成（权限 600，切勿提交 Git）\nproxies:\n"
	if len(nodeOut.lines) > 0 {
		landingText += strings.Join(nodeOut.lines, "\n") + "\n"
	}
	if embedProxies {
		if rendered, err = embedForExport(rendered, data, rulesFile, in.useGistLanding, nodeOut); err != nil {
			return "", "", meta, err
		}
	}
	if err := assertNoLeftoverPlaceholders(rendered, landingText); err != nil {
		return "", "", meta, err
	}
	meta = RenderMeta{
		CtrlBind:             in.ctrlBind,
		ProxyBind:            in.proxyBind,
		NodeCount:            len(data.VPSNodes) * 2,
		DerivedNames:         nodeOut.names,
		PersonalCount:        len(personal),
		SensitiveDirectCount: len(sensitiveEntries),
	}
	for _, b := range in.backups {
		meta.BackupSubs = append(meta.BackupSubs, b.Name)
	}
	return landingText, rendered, meta, nil
}

var (
	inputPlaceholderRe  = regexp.MustCompile(`<INPUT_[A-Z0-9_]+>`)
	injectPlaceholderRe = regexp.MustCompile(`__INJECT_[A-Z0-9_]+__`)
)

func pySetRepr(set map[string]bool) string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sortStrings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = "'" + k + "'"
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func nodeValue(node Node, key string) any {
	if v, ok := node[key]; ok {
		return v
	}
	return nil
}

func stringValue(node Node, key string) string {
	if v, ok := node[key]; ok {
		if s, isStr := v.(string); isStr {
			return s
		}
	}
	return ""
}

func pyStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "True"
		}
		return "False"
	}
	return fmt.Sprint(v)
}

func isPositiveDigits(s string) bool {
	if s == "" || s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func containsSpaceOrControl(s string) bool {
	for _, r := range s {
		if pySpace(r) || r < 32 {
			return true
		}
	}
	return false
}

// DeriveNodeNames mirrors _derive_node_names.
func DeriveNodeNames(idx int, node Node) (string, string) {
	region := strings.ToUpper(pyStrip(stringValue(node, "region")))
	rawName := fmt.Sprintf("Node%d", idx+1)
	if v, ok := node["name"]; ok {
		if s, isStr := v.(string); isStr && s != "" {
			rawName = pyStrip(s)
		}
	}
	if region == "US" || region == "AP" {
		return fmt.Sprintf("%s-Self-Direct-%s", region, rawName), fmt.Sprintf("%s-Self-Relay-%s", region, rawName)
	}
	suffix := ""
	if idx != 0 {
		suffix = "-" + rawName
	}
	return "Self-Direct-Reality" + suffix, "Self-Relay-Reality" + suffix
}

// ResolveRelayGroup mirrors _resolve_relay_group.
func ResolveRelayGroup(node Node) string {
	explicit := pyStrip(stringValue(node, "relay_group"))
	if explicit != "" && !IsPlaceholder(explicit) {
		return explicit
	}
	return "🚀 机场跳板"
}
