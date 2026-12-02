package policy

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Result is one engine invocation's exact process result (Python prints all
// command output itself; the surface layer only writes these buffers).
type Result struct {
	OutText string
	ErrText string
	Code    int
}

// RunEngine dispatches the internal `homenet __engine <subcmd>` (PR-G4,
// ruling C4-a.2 / C4-e): only safe-restore, create-snapshot and check-space
// remain, with the argument filtering, arity checks, stdout/stderr and exit
// codes of the former secrets-engine.py main(). Every other subcommand -
// including the 15 removed ones - and any arity mismatch exits non-zero. The
// frozen-golden dispatcher for the removed subcommands lives only in
// engine_golden_test.go.
func RunEngine(args []string, stdin io.Reader) Result {
	_ = stdin // no retained subcommand reads stdin
	if len(args) == 0 {
		return Result{ErrText: "usage: homenet __engine <safe-restore|create-snapshot|check-space> ...\n", Code: 1}
	}
	cmd := args[0]
	dryRun := containsArg(args, "--dry-run")
	requireManifest := containsArg(args, "--require-manifest")
	rest := engineRestArgs(args[1:])
	switch {
	case cmd == "check-space" && len(rest) >= 2:
		if res, ok := cmdCheckSpaceArgs(rest); ok {
			return res
		}
	case cmd == "safe-restore" && len(rest) == 3:
		return cmdSafeRestore(rest[0], rest[1], rest[2], dryRun, requireManifest)
	case cmd == "create-snapshot" && (len(rest) == 9 || len(rest) == 10):
		if res, ok := cmdCreateSnapshotArgs(rest); ok {
			return res
		}
	}
	return Result{ErrText: "[secrets-engine][ERR] 参数错误: " + cmd + "\n", Code: 1}
}

// engineRestArgs drops the --dry-run / --require-manifest flags, which may
// appear anywhere (secrets-engine.py main()).
func engineRestArgs(args []string) []string {
	var rest []string
	for _, a := range args {
		if a == "--dry-run" || a == "--require-manifest" {
			continue
		}
		rest = append(rest, a)
	}
	return rest
}

func containsArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

var (
	mergeInitKeyRe = regexp.MustCompile(`(?m)^([A-Za-z0-9_]+):`)
	blockKeyRe     = regexp.MustCompile(`^([A-Za-z0-9_]+):`)
	payloadKeyRe   = regexp.MustCompile(`(?m)^[ \t]*payload:[ \t]*$`)
	nodeNameRe     = regexp.MustCompile(`^  -\s+name:\s*(.+)$`)
	dialerProxyRe  = regexp.MustCompile(`^    dialer-proxy:\s*.+$`)
)

func cmdMergeInit(examplePath, targetPath string, dryRun bool) Result {
	if !fileIsFile(examplePath) {
		return Result{ErrText: "[secrets-engine][ERR] 模板不存在: " + examplePath + "\n", Code: 1}
	}
	exampleRaw, err := os.ReadFile(examplePath)
	if err != nil {
		return Result{ErrText: "[secrets-engine][ERR] 模板不存在: " + examplePath + "\n", Code: 1}
	}
	exampleText := string(exampleRaw)

	if !fileIsFile(targetPath) {
		if dryRun {
			return Result{OutText: fmt.Sprintf("[dry-run] 将从模板初始化新建: %s (chmod 600)\n", targetPath)}
		}
		if err := ensureParent(targetPath); err != nil {
			return Result{ErrText: err.Error() + "\n", Code: 1}
		}
		if err := os.WriteFile(targetPath, []byte(exampleText), 0o600); err != nil {
			return Result{ErrText: err.Error() + "\n", Code: 1}
		}
		_ = os.Chmod(targetPath, 0o600)
		return Result{OutText: fmt.Sprintf("[init] 已从模板创建: %s (chmod 600)\n", targetPath)}
	}

	existingRaw, err := os.ReadFile(targetPath)
	if err != nil {
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	existingKeys := map[string]bool{}
	for _, m := range mergeInitKeyRe.FindAllStringSubmatch(string(existingRaw), -1) {
		existingKeys[m[1]] = true
	}

	missing := mergeInitMissingBlocks(exampleText, existingKeys)
	if len(missing) == 0 {
		return Result{OutText: fmt.Sprintf("[init] 现有 %s 已包含全部顶级配置键，无需补全（保留原值）。\n", targetPath)}
	}
	names := make([]string, len(missing))
	for i, b := range missing {
		names[i] = b.key
	}
	nameList := strings.Join(names, ", ")
	if dryRun {
		return Result{OutText: fmt.Sprintf("[dry-run] 将向 %s 增量追加缺失键: %s\n", targetPath, nameList)}
	}
	trimmed := make([]string, len(missing))
	for i, b := range missing {
		trimmed[i] = pyStrip(b.text)
	}
	addition := "\n# --- 由 homenet init 增量补全的缺失键 ---\n" + strings.Join(trimmed, "\n") + "\n"
	f, err := os.OpenFile(targetPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	if _, err := f.WriteString(addition); err != nil {
		f.Close()
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	f.Close()
	_ = os.Chmod(targetPath, 0o600)
	return Result{OutText: fmt.Sprintf("[init] 已向 %s 增量追加缺失键: %s（未覆盖任何已有字段）\n", targetPath, nameList)}
}

func cmdGistPlan(secretsPath string) Result {
	data, err := ParseSecretsYAML(secretsPath)
	if err != nil {
		return Result{ErrText: "[secrets-engine][ERR] secrets.yaml 解析失败: " + err.Error() + "\n", Code: 1}
	}
	type plannedRule struct{ name, url string }
	var planned []plannedRule
	seenURLs := map[string]bool{}
	for idx, r := range data.GistRules {
		name := pyStrip(r["name"])
		if name == "" {
			name = fmt.Sprintf("high_risk_custom_%d.yaml", idx+1)
		}
		url := pyStrip(r["raw_url"])
		if IsPlaceholder(url) {
			continue
		}
		low := strings.ToLower(name)
		if strings.HasSuffix(low, ".list") || strings.HasSuffix(low, ".mrs") {
			return Result{ErrText: fmt.Sprintf("[secrets-engine][ERR] 暂不支持非 YAML 规则输入（拒绝 %s，仅支持 .yaml/.yml）\n", name), Code: 1}
		}
		if !strings.HasSuffix(low, ".yaml") && !strings.HasSuffix(low, ".yml") {
			return Result{ErrText: "[secrets-engine][ERR] 规则文件名后缀非法: " + name + "\n", Code: 1}
		}
		if ok, reason := ValidateGitHubURL(url); !ok {
			return Result{ErrText: fmt.Sprintf("[secrets-engine][ERR] 规则源 %s URL 校验失败: %s\n", name, reason), Code: 1}
		}
		if !seenURLs[url] {
			seenURLs[url] = true
			planned = append(planned, plannedRule{name, url})
		}
	}
	topURL := pyStrip(data.GistRawURL)
	if !IsPlaceholder(topURL) && !seenURLs[topURL] {
		if ok, reason := ValidateGitHubURL(topURL); !ok {
			return Result{ErrText: "[secrets-engine][ERR] gist.raw_url 校验失败: " + reason + "\n", Code: 1}
		}
		planned = append(planned, plannedRule{"high_risk_custom.yaml", topURL})
	}
	var b strings.Builder
	for _, p := range planned {
		writef(&b, "%s\t%s\n", p.name, p.url)
	}
	return Result{OutText: b.String()}
}

func cmdMergeRules(secretsPath string, candidates []string, outPath string, dryRun bool) Result {
	data, err := ParseSecretsYAML(secretsPath)
	if err != nil {
		return Result{ErrText: "[secrets-engine][ERR] secrets.yaml 解析失败: " + err.Error() + "\n", Code: 1}
	}
	var localRules []string
	for _, r := range data.HighRiskDomains {
		if IsPlaceholder(r) {
			continue
		}
		if ok, reason := ValidateClassicalRule(r); !ok {
			return Result{ErrText: fmt.Sprintf("[secrets-engine][ERR] 本地 high_risk_domains 规则非法 (%s): %s\n", r, reason), Code: 1}
		}
		localRules = append(localRules, pyStrip(r))
	}
	remoteRules, errRes := collectRemoteRules(candidates)
	if errRes != nil {
		return *errRes
	}
	var merged []string
	seen := map[string]bool{}
	for _, item := range append(append([]string{}, remoteRules...), localRules...) {
		if !seen[item] {
			seen[item] = true
			merged = append(merged, item)
		}
	}
	var stdout strings.Builder
	if len(merged) == 0 {
		stdout.WriteString("[sync] 未配置远程 Gist 规则或本地 high_risk_domains，保持占位安全空规则集。\n")
		merged = []string{"DOMAIN,invalid.local.placeholder"}
	}
	outLines := []string{
		"# 由 homenet sync 自动校验并合并生成（切勿提交 Git）",
		"payload:",
	}
	for _, item := range merged {
		outLines = append(outLines, "  - "+pyJSONQuote(item))
	}
	rendered := strings.Join(outLines, "\n") + "\n"
	if dryRun {
		stdout.WriteString(fmt.Sprintf("[dry-run] 多源规则校验与合并通过（共 %d 条），目标写入: %s\n", len(merged), outPath))
		return Result{OutText: stdout.String()}
	}
	if err := ensureParent(outPath); err != nil {
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	tmp := fmt.Sprintf("%s.tmp.%d", outPath, os.Getpid())
	if err := os.WriteFile(tmp, []byte(rendered), 0o600); err != nil {
		os.Remove(tmp)
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	if err := os.Rename(tmp, outPath); err != nil {
		os.Remove(tmp)
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	stdout.WriteString(fmt.Sprintf("[sync] 已原子更新规则文件（共 %d 条）: %s\n", len(merged), outPath))
	return Result{OutText: stdout.String()}
}

func firstRunes(s string, n int) string {
	count := 0
	for i := range s {
		if count == n {
			return s[:i]
		}
		count++
	}
	return s
}

// cmdListNodes is only called by the golden test dispatcher
// (engine_golden_dispatch_test.go); kept so 3 golden cases check production bytes.
func cmdListNodes(path string) Result {
	var b strings.Builder
	for _, n := range listNodeEntries(path) {
		role := "direct"
		if n.relay {
			role = "relay"
		}
		writef(&b, "%s\t%s\n", role, n.name)
	}
	return Result{OutText: b.String()}
}

type listNodeEntry struct {
	name  string
	relay bool
}

// listNodeEntries is the list-nodes scanner shared by the engine subcommand
// and the native probe (ListNodes).
func listNodeEntries(path string) []listNodeEntry {
	if !fileIsFile(path) {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	content := strings.ToValidUTF8(string(raw), "\uFFFD")
	type entry = listNodeEntry
	var nodes []entry
	curName := ""
	curRelay := false
	hasCur := false
	inProxies := false
	flush := func() {
		if hasCur {
			nodes = append(nodes, entry{curName, curRelay})
			hasCur = false
			curName = ""
			curRelay = false
		}
	}
	for _, line := range universalLines(content) {
		stripped := pyStrip(line)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}
		indent := 0
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		if indent == 0 {
			flush()
			inProxies = strings.HasPrefix(stripped, "proxies:")
			continue
		}
		if !inProxies {
			continue
		}
		if m := nodeNameRe.FindStringSubmatch(line); m != nil {
			flush()
			curName = Unquote(m[1])
			hasCur = true
		} else if hasCur && dialerProxyRe.MatchString(line) {
			curRelay = true
		}
	}
	flush()
	return nodes
}

type inspectPortsInfo struct {
	ExternalController string
	BindAddress        string
	MixedPort          int
	DNSListen          string
	SecretSet          bool
	SecretLen          int
	Ports              []int
}

// cmdInspectPorts is only called by the golden test dispatcher
// (engine_golden_dispatch_test.go); kept so 2 golden cases check production bytes.
func cmdInspectPorts(path string) Result {
	info := collectInspectPorts(path)
	var b strings.Builder
	b.WriteString(`{"external_controller": ` + pyJSONQuoteASCII(info.ExternalController))
	b.WriteString(`, "bind_address": ` + pyJSONQuoteASCII(info.BindAddress))
	b.WriteString(`, "mixed_port": ` + strconv.Itoa(info.MixedPort))
	b.WriteString(`, "dns_listen": ` + pyJSONQuoteASCII(info.DNSListen))
	b.WriteString(`, "secret_set": ` + strconv.FormatBool(info.SecretSet))
	b.WriteString(`, "secret_len": ` + strconv.Itoa(info.SecretLen))
	b.WriteString(`, "ports": [`)
	for i, p := range info.Ports {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.Itoa(p))
	}
	b.WriteString("]}\n")
	return Result{OutText: b.String()}
}

// collectInspectPorts parses the runtime config exactly like cmd_inspect_ports.
func collectInspectPorts(path string) inspectPortsInfo {
	info := inspectPortsInfo{MixedPort: 7890}
	if !fileIsFile(path) {
		return info
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return info
	}
	content := strings.ToValidUTF8(string(raw), "\uFFFD")
	ports := map[int]bool{}
	inDNS := false
	for _, line := range universalLines(content) {
		stripped := pyStrip(line)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}
		indent := 0
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		if indent == 0 {
			inDNS = strings.HasPrefix(stripped, "dns:")
			for i, re := range inspectPortKeyRes {
				if m := re.FindStringSubmatch(stripped); m != nil {
					n, _ := strconv.Atoi(m[1])
					ports[n] = true
					if i == 0 { // mixed-port
						info.MixedPort = n
					}
				}
			}
			if m := externalControllerRe.FindStringSubmatch(stripped); m != nil {
				val := Unquote(m[1])
				info.ExternalController = val
				if n, ok := portFromHostPort(val); ok {
					ports[n] = true
				}
			}
			if m := bindAddressRe.FindStringSubmatch(stripped); m != nil {
				info.BindAddress = Unquote(m[1])
			}
			if m := secretRe.FindStringSubmatch(stripped); m != nil {
				sval := Unquote(m[1])
				if sval != "" && !strings.Contains(sval, "<INPUT_") {
					info.SecretSet = true
					info.SecretLen = len(sval)
				}
			}
		} else if inDNS && indent == 2 {
			if m := listenRe.FindStringSubmatch(stripped); m != nil {
				val := Unquote(m[1])
				info.DNSListen = val
				if n, ok := portFromHostPort(val); ok {
					ports[n] = true
				}
			}
		}
	}
	info.Ports = make([]int, 0, len(ports))
	for p := range ports {
		info.Ports = append(info.Ports, p)
	}
	sort.Ints(info.Ports)
	return info
}

var (
	externalControllerRe = regexp.MustCompile(`^external-controller:\s*(.+)$`)
	bindAddressRe        = regexp.MustCompile(`^bind-address:\s*(.+)$`)
	secretRe             = regexp.MustCompile(`^secret:\s*(.+)$`)
	listenRe             = regexp.MustCompile(`^listen:\s*(.+)$`)
	// inspectPortKeyRes are the top-level port keys in cmd_inspect_ports
	// order (mixed-port first), compiled once instead of per line and key.
	inspectPortKeyRes = [...]*regexp.Regexp{
		regexp.MustCompile(`^mixed-port:\s*(\d+)`),
		regexp.MustCompile(`^port:\s*(\d+)`),
		regexp.MustCompile(`^socks-port:\s*(\d+)`),
		regexp.MustCompile(`^redir-port:\s*(\d+)`),
		regexp.MustCompile(`^tproxy-port:\s*(\d+)`),
	}
)

func portFromHostPort(val string) (int, bool) {
	idx := strings.LastIndex(val, ":")
	if idx < 0 {
		return 0, false
	}
	suffix := val[idx+1:]
	if !isASCIIDigits(suffix) {
		return 0, false
	}
	n, err := strconv.Atoi(suffix)
	if err != nil {
		return 0, false
	}
	return n, true
}

func cmdRender(secretsPath, templatePath, landingOut, configOut string, dryRun bool) Result {
	landing, cfg, meta, err := BuildRenderedOutputs(secretsPath, templatePath, false, "", "")
	if err != nil {
		return Result{ErrText: "[secrets-engine][ERR] 渲染校验未通过：\n" + err.Error() + "\n", Code: 1}
	}
	if dryRun {
		var b strings.Builder
		b.WriteString("[dry-run] 渲染校验通过（零 <INPUT_...> 残留）：\n")
		writef(&b, "  - 管理 API 监听: %s / 代理监听: %s\n", meta.CtrlBind, meta.ProxyBind)
		writef(&b, "  - 节点派生数: %d（%s）\n", meta.NodeCount, strings.Join(meta.DerivedNames, ", "))
		writef(&b, "  - fake-ip-filter 注入个人域名数: %d\n", meta.PersonalCount)
		writef(&b, "  - 计划输出落地节点文件: %s\n", landingOut)
		writef(&b, "  - 计划输出主配置文件  : %s\n", configOut)
		return Result{OutText: b.String()}
	}
	if err := AtomicDualWrite(landingOut, landing, configOut, cfg); err != nil {
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	return Result{OutText: fmt.Sprintf("[sync] 已双文件事务原子生成: %s 与 %s (chmod 600)\n", landingOut, configOut)}
}

func cmdExportFull(secretsPath, templatePath, outPath, rulesFile string, dryRun bool) Result {
	_, cfg, meta, err := BuildRenderedOutputs(secretsPath, templatePath, true, rulesFile, "")
	if err != nil {
		return Result{ErrText: "[secrets-engine][ERR] 完整导出校验未通过：\n" + err.Error() + "\n", Code: 1}
	}
	if dryRun {
		return Result{OutText: fmt.Sprintf("[dry-run] 真·单文件可移植导出校验通过（内嵌 %d 节点，零 type: file 本地依赖），目标: %s\n", meta.NodeCount, outPath)}
	}
	tmp, err := WritePrivateTempText(outPath, cfg, "tmp")
	if err != nil {
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	defer os.Remove(tmp)
	if err := os.Rename(tmp, outPath); err != nil {
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	return Result{OutText: fmt.Sprintf("[export] 已原子导出可移植单文件 OpenClash YAML（权限 600，零本地 file provider）: %s\n", outPath)}
}

// filepath is used by the not-yet-ported command stubs below and by path
// helpers in later milestones.
var _ = filepath.Join

// mergeInitBlock is one top-level block of the example template.
type mergeInitBlock struct{ key, text string }

// mergeInitMissingBlocks splits the example template into top-level key blocks
// and keeps only those absent from the existing target file.
func mergeInitMissingBlocks(exampleText string, existingKeys map[string]bool) []mergeInitBlock {
	var blocks []mergeInitBlock
	var curKey, curText string
	hasCur := false
	for _, line := range splitLinesKeepEnds(exampleText) {
		if m := blockKeyRe.FindStringSubmatch(line); m != nil {
			if hasCur {
				blocks = append(blocks, mergeInitBlock{curKey, curText})
			}
			curKey, curText, hasCur = m[1], line, true
		} else if hasCur {
			curText += line
		}
	}
	if hasCur {
		blocks = append(blocks, mergeInitBlock{curKey, curText})
	}
	var missing []mergeInitBlock
	for _, b := range blocks {
		if !existingKeys[b.key] {
			missing = append(missing, b)
		}
	}
	return missing
}

// collectRemoteRules validates and parses every remote candidate file exactly
// like cmd_merge_rules; the returned *Result is non-nil on the first failure.
func collectRemoteRules(candidates []string) ([]string, *Result) {
	var remoteRules []string
	for _, cpath := range candidates {
		if cpath == "" {
			continue
		}
		low := strings.ToLower(cpath)
		if strings.HasSuffix(low, ".list") || strings.HasSuffix(low, ".mrs") {
			return nil, &Result{ErrText: "[secrets-engine][ERR] 明确拒绝未实现的 .list/.mrs 规则输入: " + cpath + "\n", Code: 1}
		}
		if !fileIsFile(cpath) {
			return nil, &Result{ErrText: "[secrets-engine][ERR] 远程规则候选文件不存在: " + cpath + "\n", Code: 1}
		}
		raw, rerr := os.ReadFile(cpath)
		if rerr != nil {
			return nil, &Result{ErrText: "[secrets-engine][ERR] 远程规则候选文件不存在: " + cpath + "\n", Code: 1}
		}
		content := strings.ToValidUTF8(string(raw), "\uFFFD")
		if pyStrip(content) == "" {
			return nil, &Result{ErrText: "[secrets-engine][ERR] 拉取的规则文件为空: " + cpath + "\n", Code: 1}
		}
		headLow := strings.ToLower(firstRunes(content, 512))
		if strings.Contains(headLow, "<!doctype html") || strings.Contains(headLow, "<html") {
			return nil, &Result{ErrText: "[secrets-engine][ERR] 拉取内容疑似 HTML 错误页，拒绝覆盖: " + cpath + "\n", Code: 1}
		}
		if !payloadKeyRe.MatchString(content) {
			return nil, &Result{ErrText: "[secrets-engine][ERR] 拉取规则缺少合法 YAML payload: 键: " + cpath + "\n", Code: 1}
		}
		var fileRules []string
		for idx, line := range universalLines(content) {
			lineno := idx + 1
			stripped := pyStrip(line)
			if stripped == "" || strings.HasPrefix(stripped, "#") || stripped == "payload:" {
				continue
			}
			m := ruleItemRe.FindStringSubmatch(line)
			if m == nil {
				return nil, &Result{ErrText: fmt.Sprintf("[secrets-engine][ERR] 规则文件第 %d 行语法非法: %s\n", lineno, cpath), Code: 1}
			}
			entry := Unquote(m[1])
			if ok, reason := ValidateClassicalRule(entry); !ok {
				return nil, &Result{ErrText: fmt.Sprintf("[secrets-engine][ERR] 规则文件第 %d 行校验失败: %s\n", lineno, reason), Code: 1}
			}
			fileRules = append(fileRules, entry)
		}
		if len(fileRules) == 0 {
			return nil, &Result{ErrText: "[secrets-engine][ERR] 拉取规则中未解析到有效条目: " + cpath + "\n", Code: 1}
		}
		remoteRules = append(remoteRules, fileRules...)
	}
	return remoteRules, nil
}
