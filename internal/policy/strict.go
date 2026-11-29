// Package policy is the single source of truth for the OpenClash policy
// engine: the strict secrets.yaml subset parser, the strategy-audit names,
// the strategy renderer and the shared validators. It is a 1:1 Go port of the
// former reference implementation openclash/secrets-engine.py, deleted in
// PR-G4; its outputs are frozen in testdata/engine-golden.json.
package policy

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ValidationError mirrors SecretsValidationError: every user-facing failure
// carries the exact Python message so both engines are byte-identical.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func violation(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

// KV is an insertion-ordered string map used for gist.rules and
// subscriptions.backups entries (missing keys read as "").
type KV map[string]string

// Node is one vps_nodes entry. Values are string or bool (skip_cert_verify);
// presence is significant (type/optional keys), so a map is used.
type Node map[string]any

// NodeSpan is the [start,end) line span of a vps_nodes entry.
type NodeSpan struct{ Start, End int }

// Secrets is the fully parsed secrets.yaml model, including the defaults the
// Python engine injects for absent keys.
type Secrets struct {
	ControllerSecret string
	ControllerBind   string
	ProxyBind        string
	GistLandingURL   string
	GistToken        string
	GistRawURL       string
	GistRules        []KV
	SubPrimary       string
	SubBackups       []KV
	VPSNodes         []Node
	PersonalDomains  []string
	HighRiskDomains  []string
}

func defaultSecrets() *Secrets {
	return &Secrets{
		ControllerBind: "127.0.0.1:9090",
		ProxyBind:      "127.0.0.1",
	}
}

// Allowed key sets (strict subset whitelist).
var allowedTopKeys = map[string]bool{
	"controller_secret": true, "controller_bind": true, "proxy_bind": true,
	"gist_landing_url": true, "gist": true, "subscriptions": true,
	"vps_nodes": true, "personal_domains": true, "high_risk_domains": true,
}
var allowedGistKeys = map[string]bool{"token": true, "raw_url": true, "rules": true}
var allowedGistRuleKeys = map[string]bool{"name": true, "raw_url": true}
var allowedSubKeys = map[string]bool{"primary": true, "backups": true}
var allowedSubBackupKeys = map[string]bool{"name": true, "url": true}
var supportedNodeTypes = map[string]bool{"vless": true, "anytls": true}

var commonNodeKeys = map[string]bool{
	"type": true, "name": true, "region": true, "server": true,
	"port": true, "sni": true, "relay_group": true,
}
var vlessOnlyNodeKeys = map[string]bool{"uuid": true, "public_key": true, "short_id": true}
var anytlsOnlyNodeKeys = map[string]bool{
	"password": true, "client_fingerprint": true, "skip_cert_verify": true,
	"idle_session_check_interval": true, "idle_session_timeout": true,
	"min_idle_session": true,
}

func unionKeys(parts ...map[string]bool) map[string]bool {
	out := map[string]bool{}
	for _, p := range parts {
		for k := range p {
			out[k] = true
		}
	}
	return out
}

var allowedVlessNodeKeys = unionKeys(commonNodeKeys, vlessOnlyNodeKeys)
var allowedAnytlsNodeKeys = unionKeys(commonNodeKeys, anytlsOnlyNodeKeys)
var allowedNodeKeys = unionKeys(commonNodeKeys, vlessOnlyNodeKeys, anytlsOnlyNodeKeys)

// pySpace reports Python str.isspace (U+001C..U+001F are stripped by Python
// but are not unicode.IsSpace).
func pySpace(r rune) bool {
	if r >= 0x1c && r <= 0x1f {
		return true
	}
	return unicode.IsSpace(r)
}

func pyStrip(s string) string { return strings.TrimFunc(s, pySpace) }

func pyHasSpace(s string) bool {
	for _, r := range s {
		if pySpace(r) {
			return true
		}
	}
	return false
}

// Unquote mirrors unquote(): outer matching quotes are removed, null-ish
// scalars become empty, everything else is stripped.
func Unquote(val string) string {
	val = pyStrip(val)
	if len(val) >= 2 {
		if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
			return val[1 : len(val)-1]
		}
	}
	switch val {
	case "~", "null", "Null", "NULL":
		return ""
	}
	return val
}

// IsPlaceholder mirrors is_placeholder(): empty values and <INPUT_...>
// placeholders must never reach a rendered artifact.
func IsPlaceholder(val any) bool {
	if val == nil {
		return true
	}
	switch v := val.(type) {
	case string:
		return v == "" || strings.Contains(v, "<INPUT_")
	case bool:
		if v {
			return false
		}
		return true // Python: not False -> True
	default:
		return fmt.Sprint(v) == ""
	}
}

// ParseYAMLJSONString decodes a double-quoted YAML scalar the way the Python
// engine does with json.loads, including Python's JSON error wording.
func ParseYAMLJSONString(s string) (string, error) {
	dec := newJSONStringDecoder(s)
	return dec.decode()
}

// ParseSecretsYAML parses secrets.yaml with the strict subset grammar.
func ParseSecretsYAML(path string) (*Secrets, error) {
	data, _, _, _, err := parseSecretsYAMLCore(path, true)
	if err != nil {
		return nil, err
	}
	return data, nil
}

// ParseSecretsYAMLStrict exposes the strict flag for callers that tolerate a
// missing file (defaults only), matching parse_secrets_yaml(strict=False).
func ParseSecretsYAMLStrict(path string, strict bool) (*Secrets, error) {
	data, _, _, _, err := parseSecretsYAMLCore(path, strict)
	if err != nil {
		return nil, err
	}
	return data, nil
}

// ParseSecretsCore returns the full parser result: model, node spans, raw
// lines (newline stripped) and whether a vps_nodes section was present.
func ParseSecretsCore(path string) (*Secrets, []NodeSpan, []string, bool, error) {
	return parseSecretsYAMLCore(path, true)
}

func readFileUTF8(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(b) {
		return nil, violation("配置文件包含非法 UTF-8 字节序列（请使用 UTF-8 编码保存）: %s", path)
	}
	return b, nil
}

// universalLines mirrors open(..., encoding="utf-8").readlines(): CRLF and
// lone CR become line breaks, and a trailing newline does not add an empty
// final element.
func universalLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	if text == "" {
		return nil
	}
	parts := strings.Split(text, "\n")
	if parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}

// secretsParser is the line-by-line parser state of parse_secrets_yaml.
type secretsParser struct {
	data           *Secrets
	section        string
	subSection     string
	curObj         Node
	curObjSeen     map[string]bool
	seenTop        map[string]bool
	seenSub        map[string]map[string]bool
	hasVPSSection  bool
	vpsSectionEnd  int
	nodeStartLines []int
}

func parseSecretsYAMLCore(path string, strict bool) (*Secrets, []NodeSpan, []string, bool, error) {
	data := defaultSecrets()
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		if strict {
			return nil, nil, nil, false, violation("配置文件不存在: %s", path)
		}
		return data, nil, nil, false, nil
	}
	raw, rerr := readFileUTF8(path)
	if rerr != nil {
		if _, ok := rerr.(*ValidationError); ok {
			return nil, nil, nil, false, rerr
		}
		if strict {
			return nil, nil, nil, false, violation("配置文件不存在: %s", path)
		}
		return data, nil, nil, false, nil
	}
	lines := universalLines(string(raw))
	p := &secretsParser{
		data:          data,
		seenTop:       map[string]bool{},
		seenSub:       map[string]map[string]bool{"gist": {}, "subscriptions": {}},
		vpsSectionEnd: len(lines),
	}
	for idx, line := range lines {
		if err := p.parseLine(idx+1, line); err != nil {
			return nil, nil, nil, false, err
		}
	}
	if err := validateNodeProtocolKeys(data.VPSNodes); err != nil {
		return nil, nil, nil, false, err
	}
	var spans []NodeSpan
	for i, start := range p.nodeStartLines {
		end := p.vpsSectionEnd
		if i+1 < len(p.nodeStartLines) {
			end = p.nodeStartLines[i+1]
		}
		spans = append(spans, NodeSpan{Start: start, End: end})
	}
	return data, spans, lines, p.hasVPSSection, nil
}

// parseLine handles one physical line: tab/indent checks, then dispatch to
// the top-level key or the current section handler.
func (p *secretsParser) parseLine(lineno int, line string) error {
	if strings.Contains(line, "\t") {
		return violation("第 %d 行包含非法 Tab 缩进，请使用 2 空格缩进", lineno)
	}
	stripped := pyStrip(line)
	if stripped == "" || strings.HasPrefix(stripped, "#") {
		return nil
	}
	indent := 0
	for indent < len(line) && line[indent] == ' ' {
		indent++
	}
	if indent%2 != 0 {
		return violation("第 %d 行缩进非法（%d 空格，仅允许偶数空格缩进）", lineno, indent)
	}
	if indent == 0 {
		return p.parseTopLevel(lineno, stripped)
	}
	switch p.section {
	case "":
		return violation("第 %d 行缩进内容缺少顶级键归属", lineno)
	case "gist", "subscriptions":
		return p.parseGistOrSubs(lineno, indent, stripped)
	case "vps_nodes":
		return p.parseVPSNodeLine(lineno, indent, stripped)
	case "personal_domains", "high_risk_domains":
		if indent != 2 || !strings.HasPrefix(stripped, "- ") {
			return violation("第 %d 行 %s 必须为 2 空格缩进列表项", lineno, p.section)
		}
		if val := Unquote(pyStrip(stripped[2:])); val != "" {
			if p.section == "personal_domains" {
				p.data.PersonalDomains = append(p.data.PersonalDomains, val)
			} else {
				p.data.HighRiskDomains = append(p.data.HighRiskDomains, val)
			}
		}
		return nil
	}
	return violation("第 %d 行无法识别的结构上下文", lineno)
}

func (p *secretsParser) parseTopLevel(lineno int, stripped string) error {
	if p.section == "vps_nodes" {
		p.vpsSectionEnd = lineno - 1
	}
	p.subSection = ""
	p.curObj = nil
	p.curObjSeen = nil
	if !strings.Contains(stripped, ":") {
		return violation("第 %d 行缺少键值分隔符 ':'", lineno)
	}
	k, v := splitOnce(stripped, ":")
	k = pyStrip(k)
	v = pyStrip(v)
	if !allowedTopKeys[k] {
		return violation("第 %d 行包含未定义的顶级字段: %s", lineno, k)
	}
	if p.seenTop[k] {
		return violation("第 %d 行检测到重复顶级键: %s", lineno, k)
	}
	p.seenTop[k] = true
	p.section = k
	if k == "vps_nodes" {
		p.hasVPSSection = true
	}
	switch k {
	case "controller_secret", "controller_bind", "proxy_bind", "gist_landing_url":
		setScalarTop(p.data, k, Unquote(v))
	default:
		if v != "" {
			return violation("第 %d 行字段 %s 应为块级对象或列表，不允许行内标量值", lineno, k)
		}
	}
	return nil
}

func (p *secretsParser) parseGistOrSubs(lineno, indent int, stripped string) error {
	section := p.section
	isItemList := (section == "gist" && p.subSection == "rules") || (section == "subscriptions" && p.subSection == "backups")
	if indent == 2 && !strings.HasPrefix(stripped, "- ") {
		return p.parseGistOrSubsKey(lineno, stripped)
	}
	if !isItemList || (indent != 4 && indent != 6) {
		return violation("第 %d 行 %s 下存在非法缩进或语法", lineno, section)
	}
	allowedItem := allowedGistRuleKeys
	list := &p.data.GistRules
	if section == "subscriptions" {
		allowedItem = allowedSubBackupKeys
		list = &p.data.SubBackups
	}
	if indent == 4 && strings.HasPrefix(stripped, "- ") {
		itemBody := pyStrip(stripped[2:])
		p.curObj = Node{}
		p.curObjSeen = map[string]bool{}
		if !strings.Contains(itemBody, ":") {
			return violation("第 %d 行 %s.%s 条目格式非法", lineno, section, p.subSection)
		}
		ik, iv := splitOnce(itemBody, ":")
		ik = pyStrip(ik)
		if !allowedItem[ik] {
			return violation("第 %d 行 %s.%s 包含未定义字段: %s", lineno, section, p.subSection, ik)
		}
		p.curObj[ik] = Unquote(iv)
		p.curObjSeen[ik] = true
		kv := KV{}
		for kk, vv := range p.curObj {
			kv[kk] = vv.(string)
		}
		*list = append(*list, kv)
		return nil
	}
	if indent != 6 || p.curObj == nil || !strings.Contains(stripped, ":") {
		return violation("第 %d 行 %s.%s 缩进或结构非法", lineno, section, p.subSection)
	}
	ik, iv := splitOnce(stripped, ":")
	ik = pyStrip(ik)
	if !allowedItem[ik] {
		return violation("第 %d 行 %s.%s 包含未定义字段: %s", lineno, section, p.subSection, ik)
	}
	if p.curObjSeen[ik] {
		return violation("第 %d 行 %s.%s 条目检测到重复键: %s", lineno, section, p.subSection, ik)
	}
	p.curObj[ik] = Unquote(iv)
	p.curObjSeen[ik] = true
	last := len(*list) - 1
	if last < 0 {
		return violation("第 %d 行 %s.%s 缩进或结构非法", lineno, section, p.subSection)
	}
	(*list)[last][ik] = Unquote(iv)
	return nil
}

// parseGistOrSubsKey handles an indent-2 "key: value" line of gist or
// subscriptions.
func (p *secretsParser) parseGistOrSubsKey(lineno int, stripped string) error {
	section := p.section
	allowedK := allowedGistKeys
	if section == "subscriptions" {
		allowedK = allowedSubKeys
	}
	if !strings.Contains(stripped, ":") {
		return violation("第 %d 行缺少 ':'", lineno)
	}
	k, v := splitOnce(stripped, ":")
	k = pyStrip(k)
	v = pyStrip(v)
	if !allowedK[k] {
		return violation("第 %d 行 %s 中包含未定义字段: %s", lineno, section, k)
	}
	if p.seenSub[section][k] {
		return violation("第 %d 行 %s 中检测到重复键: %s", lineno, section, k)
	}
	p.seenSub[section][k] = true
	if (k == "rules" && section == "gist") || (k == "backups" && section == "subscriptions") {
		if v != "" && v != "[]" {
			return violation("第 %d 行 %s.%s 应为列表，不允许标量值", lineno, section, k)
		}
		p.subSection = k
		p.curObj = nil
		p.curObjSeen = nil
		return nil
	}
	p.subSection = ""
	switch {
	case section == "gist" && k == "token":
		p.data.GistToken = Unquote(v)
	case section == "gist":
		p.data.GistRawURL = Unquote(v)
	case k == "primary":
		p.data.SubPrimary = Unquote(v)
	}
	return nil
}

func (p *secretsParser) parseVPSNodeLine(lineno, indent int, stripped string) error {
	if indent == 2 && strings.HasPrefix(stripped, "- ") {
		itemBody := pyStrip(stripped[2:])
		p.curObj = Node{}
		p.curObjSeen = map[string]bool{}
		if !strings.Contains(itemBody, ":") {
			return violation("第 %d 行 vps_nodes 节点项格式非法", lineno)
		}
		ik, iv := splitOnce(itemBody, ":")
		ik = pyStrip(ik)
		if !allowedNodeKeys[ik] {
			return violation("第 %d 行 vps_nodes 包含未定义字段: %s", lineno, ik)
		}
		val, err := parseNodeFieldValue(ik, iv, lineno)
		if err != nil {
			return err
		}
		p.curObj[ik] = val
		p.curObjSeen[ik] = true
		p.data.VPSNodes = append(p.data.VPSNodes, p.curObj)
		p.nodeStartLines = append(p.nodeStartLines, lineno-1)
		return nil
	}
	if indent != 4 || p.curObj == nil || !strings.Contains(stripped, ":") {
		return violation("第 %d 行 vps_nodes 缩进或结构非法", lineno)
	}
	ik, iv := splitOnce(stripped, ":")
	ik = pyStrip(ik)
	if !allowedNodeKeys[ik] {
		return violation("第 %d 行 vps_nodes 包含未定义字段: %s", lineno, ik)
	}
	if p.curObjSeen[ik] {
		return violation("第 %d 行 vps_nodes 节点检测到重复键: %s", lineno, ik)
	}
	val, err := parseNodeFieldValue(ik, iv, lineno)
	if err != nil {
		return err
	}
	p.curObj[ik] = val
	p.curObjSeen[ik] = true
	return nil
}

// validateNodeProtocolKeys rejects cross-protocol node fields.
func validateNodeProtocolKeys(nodes []Node) error {
	for idx, node := range nodes {
		proto, err := resolveNodeType(node, idx)
		if err != nil {
			return err
		}
		allowedForProto := allowedVlessNodeKeys
		if proto == "anytls" {
			allowedForProto = allowedAnytlsNodeKeys
		}
		var disallowed []string
		for k := range node {
			if !allowedForProto[k] {
				disallowed = append(disallowed, k)
			}
		}
		if len(disallowed) > 0 {
			sort.Strings(disallowed)
			return violation("vps_nodes[%d] (type=%s) 包含跨协议或不允许的字段: %s", idx, proto, strings.Join(disallowed, ", "))
		}
	}
	return nil
}

func setScalarTop(data *Secrets, k, v string) {
	switch k {
	case "controller_secret":
		data.ControllerSecret = v
	case "controller_bind":
		data.ControllerBind = v
	case "proxy_bind":
		data.ProxyBind = v
	case "gist_landing_url":
		data.GistLandingURL = v
	}
}

// splitOnce mirrors str.split(sep, 1).
func splitOnce(s, sep string) (string, string) {
	if i := strings.Index(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):]
	}
	return s, ""
}

// ResolveNodeType mirrors _resolve_node_type.
func ResolveNodeType(node Node, idx int) (string, error) { return resolveNodeType(node, idx) }

func resolveNodeType(node Node, idx int) (string, error) {
	raw, ok := node["type"]
	if !ok {
		return "vless", nil
	}
	s, isStr := raw.(string)
	if !isStr || s == "" {
		return "", violation("vps_nodes[%d].type 不能为空（省略时默认 vless，显式填写仅支持 vless / anytls）", idx)
	}
	if !supportedNodeTypes[s] {
		return "", violation("vps_nodes[%d].type 不支持未知协议: %s（仅支持 vless / anytls）", idx, s)
	}
	return s, nil
}

func parseNodeFieldValue(key, rawVal string, lineno int) (any, error) {
	decoded, wasQuoted, isNull, err := parseYAMLScalar(rawVal, key, lineno, key == "password")
	if err != nil {
		return nil, err
	}
	if key == "skip_cert_verify" {
		if !wasQuoted && !isNull {
			switch decoded {
			case "true", "True", "TRUE":
				return true, nil
			case "false", "False", "FALSE":
				return false, nil
			}
		}
		return decoded, nil
	}
	return decoded, nil
}

func parseYAMLScalar(rawVal, fieldName string, lineno int, redactValue bool) (string, bool, bool, error) {
	s := pyStrip(rawVal)
	if s == "" {
		return "", false, true, nil
	}
	switch s[0] {
	case '"':
		decoded, err := ParseYAMLJSONString(s)
		if err != nil {
			if errors.Is(err, errNotString) {
				return "", false, false, violation("第 %d 行 %s 双引号标量必须为字符串", lineno, fieldName)
			}
			detail := ""
			if !redactValue {
				detail = fmt.Sprintf("（%s）", err.Error())
			}
			return "", false, false, violation("第 %d 行 %s 双引号字符串语法非法（请检查引号与反斜杠转义）%s", lineno, fieldName, detail)
		}
		return decoded, true, false, nil
	case '\'':
		if len(s) < 2 || s[len(s)-1] != '\'' {
			return "", false, false, violation("第 %d 行 %s 单引号字符串语法非法（单引号须使用 '' 转义）", lineno, fieldName)
		}
		inner := s[1 : len(s)-1]
		var out strings.Builder
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\'' {
				if i+1 < len(inner) && inner[i+1] == '\'' {
					out.WriteByte('\'')
					i++
					continue
				}
				return "", false, false, violation("第 %d 行 %s 单引号字符串语法非法（单引号须使用 '' 转义）", lineno, fieldName)
			}
			out.WriteByte(inner[i])
		}
		return out.String(), true, false, nil
	}
	switch s {
	case "~", "null", "Null", "NULL":
		return "", false, true, nil
	}
	return s, false, false, nil
}

// ParseStrictNonNegInt mirrors _parse_strict_nonneg_int.
func ParseStrictNonNegInt(val any, allowZero bool) (int, bool) {
	switch v := val.(type) {
	case bool:
		return 0, false
	case int:
		if (allowZero && v >= 0) || (!allowZero && v > 0) {
			return v, true
		}
		return 0, false
	case string:
		if !isStrictNonNegDigits(v) {
			return 0, false
		}
		n, ok := parseASCIIToInt(v)
		if !ok {
			return 0, false
		}
		if (allowZero && n >= 0) || (!allowZero && n > 0) {
			return n, true
		}
	}
	return 0, false
}

func isStrictNonNegDigits(s string) bool {
	if s == "0" {
		return true
	}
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

func parseASCIIToInt(s string) (int, bool) {
	n := 0
	for i := 0; i < len(s); i++ {
		d := int(s[i] - '0')
		if n > (1<<31-1-d)/10 {
			return 0, false
		}
		n = n*10 + d
	}
	return n, true
}
