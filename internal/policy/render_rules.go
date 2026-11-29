package policy

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"
)

func loadPrivateRulesForExport(data *Secrets, rulesFile string) ([]string, error) {
	var merged []string
	seen := map[string]bool{}
	if rulesFile != "" && fileIsFile(rulesFile) {
		raw, err := os.ReadFile(rulesFile)
		if err != nil {
			return nil, &ValidationError{Msg: "无法读取规则文件: " + rulesFile}
		}
		for _, line := range universalLines(string(raw)) {
			m := ruleItemRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			entry := Unquote(m[1])
			if entry == "" || IsPlaceholder(entry) || seen[entry] {
				continue
			}
			if ok, reason := ValidateClassicalRule(entry); !ok {
				return nil, &ValidationError{Msg: fmt.Sprintf("私有规则文件包含非法条目 (%s): %s", entry, reason)}
			}
			seen[entry] = true
			merged = append(merged, entry)
		}
	}
	for _, r := range data.HighRiskDomains {
		if IsPlaceholder(r) {
			continue
		}
		entry := pyStrip(r)
		if seen[entry] {
			continue
		}
		if ok, reason := ValidateClassicalRule(entry); !ok {
			return nil, &ValidationError{Msg: fmt.Sprintf("本地 high_risk_domains 规则非法 (%s): %s", entry, reason)}
		}
		seen[entry] = true
		merged = append(merged, entry)
	}
	return merged, nil
}

var ruleItemRe = regexp.MustCompile(`^[ \t]*-[ \t]+(.+?)[ \t]*$`)

func loadDomesticSensitiveEntries(listPath string) ([][2]string, error) {
	if listPath == "" || !fileIsFile(listPath) {
		shown := listPath
		if shown == "" {
			shown = "(empty)"
		}
		return nil, &ValidationError{Msg: "国内敏感直连规则源不存在: " + shown}
	}
	raw, err := os.ReadFile(listPath)
	if err != nil {
		return nil, &ValidationError{Msg: "国内敏感直连规则源不存在: " + listPath}
	}
	if !utf8.Valid(raw) {
		return nil, &ValidationError{Msg: "国内敏感直连规则源包含非法 UTF-8 字节序列: " + listPath}
	}
	var entries [][2]string
	seen := map[[2]string]bool{}
	for idx, line := range universalLines(string(raw)) {
		lineno := idx + 1
		stripped := pyStrip(line)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}
		rawParts := strings.Split(stripped, ",")
		parts := make([]string, len(rawParts))
		for i, p := range rawParts {
			parts[i] = pyStrip(p)
		}
		if len(parts) != 2 {
			return nil, &ValidationError{Msg: fmt.Sprintf("国内敏感直连规则源第 %d 行字段数量非法（仅允许 TYPE,domain）: %s", lineno, stripped)}
		}
		rtype, rawHost := parts[0], parts[1]
		if rtype != "DOMAIN" && rtype != "DOMAIN-SUFFIX" {
			return nil, &ValidationError{Msg: fmt.Sprintf("国内敏感直连规则源第 %d 行类型不受支持（仅允许 DOMAIN 或 DOMAIN-SUFFIX）: %s", lineno, rtype)}
		}
		if rawHost == "" || pyHasSpace(rawHost) || strings.Contains(rawHost, "://") ||
			strings.ContainsAny(rawHost, "/?#:@*+") || strings.HasPrefix(rawHost, ".") {
			shown := rawHost
			if shown == "" {
				shown = "(empty)"
			}
			return nil, &ValidationError{Msg: fmt.Sprintf("国内敏感直连规则源第 %d 行域名包含非法字符或格式错误: %s", lineno, shown)}
		}
		normHost := strings.ToLower(strings.TrimRight(rawHost, "."))
		if normHost == "" || !strings.Contains(normHost, ".") {
			return nil, &ValidationError{Msg: fmt.Sprintf("国内敏感直连规则源第 %d 行禁止空主机或单标签/顶级域名: %s", lineno, rawHost)}
		}
		hostNoBracket := strings.Trim(normHost, "[]")
		if isIPLiteral(hostNoBracket) {
			return nil, &ValidationError{Msg: fmt.Sprintf("国内敏感直连规则源第 %d 行禁止 IP 字面量: %s", lineno, rawHost)}
		}
		if !matchDomainRE(normHost) {
			return nil, &ValidationError{Msg: fmt.Sprintf("国内敏感直连规则源第 %d 行域名格式非法: %s", lineno, rawHost)}
		}
		item := [2]string{rtype, normHost}
		if !seen[item] {
			seen[item] = true
			entries = append(entries, item)
		}
	}
	if len(entries) == 0 {
		return nil, &ValidationError{Msg: "国内敏感直连规则源为空（未包含有效规则）: " + listPath}
	}
	return entries, nil
}

func isIPLiteral(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

func collectNameserverPolicyKeys(cfgText string) map[string]bool {
	keys := map[string]bool{}
	inDNS, inPolicy := false, false
	for _, raw := range universalLines(cfgText) {
		stripped := pyStrip(raw)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}
		indent := 0
		for indent < len(raw) && raw[indent] == ' ' {
			indent++
		}
		if indent == 0 {
			inDNS = stripped == "dns:"
			inPolicy = false
			continue
		}
		if inDNS && indent == 2 {
			inPolicy = stripped == "nameserver-policy:"
			continue
		}
		if inPolicy && indent == 4 && !strings.HasPrefix(stripped, "- ") && strings.Contains(stripped, ":") {
			idx := strings.LastIndex(stripped, ":")
			keys[Unquote(pyStrip(stripped[:idx]))] = true
		}
	}
	return keys
}

// splitLinesKeepEnds mirrors str.splitlines(keepends=True) for LF/CRLF files.
func splitLinesKeepEnds(text string) []string {
	if text == "" {
		return nil
	}
	var out []string
	start := 0
	for i := 0; i < len(text); i++ {
		if text[i] == '\n' {
			out = append(out, text[start:i+1])
			start = i + 1
		}
	}
	if start < len(text) {
		out = append(out, text[start:])
	}
	return out
}

func removeYAMLSubblock(text, sectionHeader, subkey string) string {
	lines := splitLinesKeepEnds(text)
	var out strings.Builder
	inSection, skipping := false, false
	for _, line := range lines {
		stripped := pyStrip(line)
		indent := 0
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		if indent == 0 && stripped != "" && !strings.HasPrefix(stripped, "#") {
			inSection = strings.HasPrefix(stripped, sectionHeader)
			skipping = false
			out.WriteString(line)
			continue
		}
		if inSection {
			if skipping {
				if stripped != "" && !strings.HasPrefix(stripped, "#") && indent <= 2 {
					skipping = false
				} else {
					continue
				}
			}
			if indent == 2 && strings.HasPrefix(stripped, subkey+":") {
				skipping = true
				continue
			}
		}
		out.WriteString(line)
	}
	return out.String()
}

func inlineLandingNodesInGroups(text string, directNames, relayNames []string) string {
	lines := splitLinesKeepEnds(text)
	start := -1
	end := len(lines)
	for i, line := range lines {
		if start < 0 {
			if pyStrip(line) == "proxy-groups:" {
				start = i
			}
			continue
		}
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' && line[0] != '#' && line[0] != '\n' {
			end = i
			break
		}
	}
	if start < 0 {
		return text
	}
	allNames := append(append([]string{}, directNames...), relayNames...)
	var out strings.Builder
	for _, l := range lines[:start+1] {
		out.WriteString(l)
	}
	for _, block := range splitGroupBlocks(lines[start+1 : end]) {
		for _, l := range inlineLandingBlock(block, directNames, relayNames, allNames) {
			out.WriteString(l)
		}
	}
	for _, l := range lines[end:] {
		out.WriteString(l)
	}
	return out.String()
}

// splitGroupBlocks cuts the proxy-groups body at every "- name:" line.
func splitGroupBlocks(body []string) [][]string {
	var blocks [][]string
	var current []string
	for _, line := range body {
		if nameLineRe.MatchString(line) && len(current) > 0 {
			blocks = append(blocks, current)
			current = []string{line}
		} else {
			current = append(current, line)
		}
	}
	if len(current) > 0 {
		blocks = append(blocks, current)
	}
	return blocks
}

// inlineLandingBlock replaces a group's `use: [landing_nodes]` with the
// explicit landing node names; groups without it are returned unchanged.
func inlineLandingBlock(block, directNames, relayNames, allNames []string) []string {
	name := ""
	if m := groupNameRe.FindStringSubmatch(block[0]); m != nil {
		name = strings.Trim(m[1], `"`)
		name = pyStrip(name)
	}
	hasUse := false
	for _, ln := range block {
		if landingUseItemRe.MatchString(ln) {
			hasUse = true
			break
		}
	}
	if !hasUse {
		return block
	}
	var names []string
	if strings.Contains(name, "自建直连") {
		names = append([]string{}, directNames...)
	} else if strings.Contains(name, "自建中转") {
		names = append([]string{}, relayNames...)
	} else {
		names = append([]string{}, allNames...)
	}

	var kept []string
	for i := 0; i < len(block); {
		if useKeyRe.MatchString(block[i]) && i+1 < len(block) && landingUseItemRe.MatchString(block[i+1]) {
			i += 2
			continue
		}
		kept = append(kept, block[i])
		i++
	}
	return insertGroupProxyItems(kept, names)
}

// insertGroupProxyItems appends names after the last existing proxies item,
// or adds a proxies list (REJECT when empty) right after the name line.
func insertGroupProxyItems(kept, names []string) []string {
	proxiesIdx := -1
	itemIndent := "      "
	for j, line := range kept {
		if m := proxiesKeyRe.FindStringSubmatch(line); m != nil {
			proxiesIdx = j
			itemIndent = m[1] + "  "
			break
		}
	}
	var items []string
	for _, n := range names {
		items = append(items, fmt.Sprintf("%s- %s\n", itemIndent, pyJSONQuote(n)))
	}
	if proxiesIdx < 0 {
		fallback := []string{}
		if len(items) == 0 {
			fallback = []string{itemIndent + "- REJECT\n"}
		} else {
			fallback = items
		}
		return append(append([]string{kept[0], "    proxies:\n"}, fallback...), kept[1:]...)
	}
	if len(items) == 0 {
		return kept
	}
	last := proxiesIdx
	j := proxiesIdx + 1
	for j < len(kept) && listItemRe.MatchString(kept[j]) {
		last = j
		j++
	}
	return append(kept[:last+1], append(items, kept[last+1:]...)...)
}

var (
	nameLineRe       = regexp.MustCompile(`^\s*-\s+name:\s*`)
	groupNameRe      = regexp.MustCompile(`^\s*-\s+name:\s*(.+?)\s*$`)
	landingUseItemRe = regexp.MustCompile(`^\s+-\s+landing_nodes\s*$`)
	useKeyRe         = regexp.MustCompile(`^\s+use:\s*$`)
	proxiesKeyRe     = regexp.MustCompile(`^(\s+)proxies:\s*$`)
	listItemRe       = regexp.MustCompile(`^\s+-\s+`)
)

func expandHighRiskRulesInCfg(text string, privateRules []string) (string, error) {
	lines := splitLinesKeepEnds(text)
	var out strings.Builder
	for _, line := range lines {
		trimmed := strings.TrimRight(line, "\n")
		if m := highRiskRuleSetRe.FindStringSubmatch(trimmed); m != nil {
			prefix := m[1]
			rest := strings.Split(m[2], ",")
			for i := range rest {
				rest[i] = pyStrip(rest[i])
			}
			policy := rest[0]
			extra := rest[1:]
			for _, item := range privateRules {
				expanded, err := expandClassicalRule(item, policy, extra)
				if err != nil {
					return "", err
				}
				out.WriteString(prefix + expanded + "\n")
			}
		} else {
			out.WriteString(line)
		}
	}
	return out.String(), nil
}

var highRiskRuleSetRe = regexp.MustCompile(`^(\s*-\s+)RULE-SET,high_risk_custom,(.+?)\s*$`)

func expandClassicalRule(rule, targetPolicy string, extraFlags []string) (string, error) {
	depth := 0
	var fields []string
	start := 0
	for idx := 0; idx < len(rule); idx++ {
		switch rule[idx] {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return "", &ValidationError{Msg: "私有规则括号不匹配: " + rule}
			}
		case ',':
			if depth == 0 {
				fields = append(fields, pyStrip(rule[start:idx]))
				start = idx + 1
			}
		}
	}
	fields = append(fields, pyStrip(rule[start:]))
	if depth != 0 || len(fields) < 2 || fields[0] == "" || fields[1] == "" {
		return "", &ValidationError{Msg: "私有规则字段格式非法: " + rule}
	}
	var flags []string
	for _, f := range fields[2:] {
		if f != "" {
			flags = append(flags, f)
		}
	}
	for _, f := range flags {
		if f != "no-resolve" {
			return "", &ValidationError{Msg: "私有规则包含不支持的附加标志: " + rule}
		}
	}
	merged := mergeFlags(flags, extraFlags)
	parts := append([]string{fields[0], fields[1], targetPolicy}, merged...)
	return strings.Join(parts, ","), nil
}

func mergeFlags(a []string, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range append(append([]string{}, a...), b...) {
		f = pyStrip(f)
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}

func assertNoFileProviders(cfgText string) error {
	inProviders := false
	for lineno, line := range universalLines(cfgText) {
		stripped := pyStrip(line)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}
		indent := 0
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		if indent == 0 {
			inProviders = strings.HasPrefix(stripped, "proxy-providers:") || strings.HasPrefix(stripped, "rule-providers:")
			continue
		}
		if inProviders && fileProviderRe.MatchString(stripped) {
			return &ValidationError{Msg: fmt.Sprintf("独立导出断言失败：第 %d 行仍残留 type: file 本地 provider", lineno+1)}
		}
	}
	return nil
}

var fileProviderRe = regexp.MustCompile(`^type:\s*file\b`)
