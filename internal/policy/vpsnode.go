package policy

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// update-vps-node: read the six pull-vps client fields from stdin, validate
// them strictly and rewrite exactly the matched VLESS node block in place.

var (
	firstAttrRe = regexp.MustCompile(`^(  -\s+)([A-Za-z0-9_]+)(\s*:\s*).*$`)
	nodeAttrRe  = regexp.MustCompile(`^(    )([A-Za-z0-9_]+)(\s*:\s*).*$`)
)

// vpsFields holds the six stripped pull-vps client fields.
type vpsFields struct {
	server, portRaw, uuid, pub, sid, sni string
}

// vpsTarget is the matched VLESS node lookup result.
type vpsTarget struct {
	node      Node
	proto     string
	spanIdx   int
	available []string
}

func cmdUpdateVPSNode(stdin io.Reader, secretsPath, nodeName string, dryRun bool) Result {
	if !fileIsFile(secretsPath) {
		return Result{
			ErrText: fmt.Sprintf("[pull-vps][ERR] 未找到本地凭据文件: %s；请先从 openclash/secrets.example.yaml 初始化（或运行 ./homenet init）\n", secretsPath),
			Code:    1,
		}
	}
	data, spans, lines, hasVPSSection, err := parseSecretsYAMLCore(secretsPath, true)
	if err != nil {
		return Result{ErrText: fmt.Sprintf("[pull-vps][ERR] 现有 %s 语法异常，拒绝修改: %s\n", secretsPath, err.Error()), Code: 1}
	}
	tgt := findVPSTarget(data, len(spans), nodeName)
	if tgt.node != nil && tgt.proto != "vless" {
		return Result{
			ErrText: fmt.Sprintf("[pull-vps][ERR] 节点 '%s' 协议为 %s，不支持该协议回填（pull-vps 仅支持 VLESS 节点）\n", nodeName, tgt.proto),
			Code:    1,
		}
	}
	f, stderr := readVPSPayload(stdin)
	if stderr != "" {
		return Result{ErrText: stderr, Code: 1}
	}
	if !hasVPSSection {
		return Result{ErrText: fmt.Sprintf("[pull-vps][ERR] %s 中未找到 vps_nodes 段落\n", secretsPath), Code: 1}
	}
	if tgt.node == nil || tgt.spanIdx < 0 {
		avail := "(空)"
		if len(tgt.available) > 0 {
			avail = strings.Join(tgt.available, ", ")
		}
		return Result{ErrText: fmt.Sprintf("[pull-vps][ERR] 未在 vps_nodes 中找到节点 '%s'（现有节点: %s）\n", nodeName, avail), Code: 1}
	}

	portNum, _ := strconv.Atoi(f.portRaw)
	updates := map[string]string{
		"server":     pyJSONQuote(f.server),
		"port":       pyJSONQuote(strconv.Itoa(portNum)),
		"uuid":       pyJSONQuote(f.uuid),
		"sni":        pyJSONQuote(f.sni),
		"public_key": pyJSONQuote(f.pub),
		"short_id":   pyJSONQuote(f.sid),
	}
	span := spans[tgt.spanIdx]
	if span.Start < 0 || span.End > len(lines) || span.Start > span.End {
		return Result{ErrText: fmt.Sprintf("[pull-vps][ERR] 现有 %s 语法异常，拒绝修改: 节点行区间非法\n", secretsPath), Code: 1}
	}
	newBlock := rewriteVPSNodeBlock(lines[span.Start:span.End], updates)
	outLines := make([]string, 0, len(lines)+len(newBlock))
	outLines = append(outLines, lines[:span.Start]...)
	outLines = append(outLines, newBlock...)
	outLines = append(outLines, lines[span.End:]...)
	rendered := strings.Join(outLines, "\n") + "\n"

	shortPrefix := f.sid
	if len(shortPrefix) > 2 {
		shortPrefix = shortPrefix[:2]
	}
	if dryRun {
		return Result{OutText: fmt.Sprintf(
			"[dry-run] 校验通过，计划原地更新节点 %s（server=%s, port=%d, sni=%s, uuid=<REDACTED>, public_key=<REDACTED>, short_id=%s****）\n",
			nodeName, f.server, portNum, f.sni, shortPrefix)}
	}
	bakPath := secretsPath + ".bak"
	if res, ok := writeVPSSecrets(secretsPath, bakPath, rendered); !ok {
		return res
	}
	return Result{OutText: fmt.Sprintf(
		"[pull-vps] 已备份 %s (600) 并安全更新节点 %s（server=%s, port=%d, sni=%s, uuid=<REDACTED>, public_key=<REDACTED>, short_id=%s****）\n",
		bakPath, nodeName, f.server, portNum, f.sni, shortPrefix)}
}

// findVPSTarget locates the first vps_nodes entry named nodeName and lists
// every named node in order for the not-found message.
func findVPSTarget(data *Secrets, nSpans int, nodeName string) vpsTarget {
	tgt := vpsTarget{spanIdx: -1}
	for idx, node := range data.VPSNodes {
		name := stringValue(node, "name")
		if name != "" {
			tgt.available = append(tgt.available, name)
		}
		if tgt.node == nil && name == nodeName {
			tgt.node = node
			tgt.proto, _ = resolveNodeType(node, idx)
			if idx < nSpans {
				tgt.spanIdx = idx
			}
		}
	}
	return tgt
}

// readVPSPayload decodes and validates the stdin JSON; a non-empty second
// return is the exact stderr text.
func readVPSPayload(stdin io.Reader) (vpsFields, string) {
	raw, rerr := io.ReadAll(stdin)
	if rerr != nil || pyStrip(string(raw)) == "" {
		return vpsFields{}, "[pull-vps][ERR] 从 VPS 拉取的 JSON 输出为空，拒绝更新本地 secrets.yaml\n"
	}
	payload, perr := decodeJSONObject(raw)
	if perr != nil {
		if perr == errNotJSONObject {
			return vpsFields{}, "[pull-vps][ERR] VPS 参数 JSON 根节点必须为对象\n"
		}
		return vpsFields{}, fmt.Sprintf("[pull-vps][ERR] 无法解析 VPS 返回的 JSON（可能包含 SSH 报错或截断）: %s\n", perr.Error())
	}
	var errs []string
	for _, k := range []string{"server", "port", "uuid", "public_key", "short_id", "sni"} {
		v, ok := payload[k]
		if !ok || v == nil || pyStrip(pyScalarStr(v)) == "" {
			errs = append(errs, "缺少必填字段或为空: "+k)
		}
	}
	f := vpsFields{
		server:  pyStrip(pyScalarStr(payload["server"])),
		portRaw: pyStrip(pyScalarStr(payload["port"])),
		uuid:    pyStrip(pyScalarStr(payload["uuid"])),
		pub:     pyStrip(pyScalarStr(payload["public_key"])),
		sid:     pyStrip(pyScalarStr(payload["short_id"])),
		sni:     pyStrip(pyScalarStr(payload["sni"])),
	}
	errs = append(errs, validateVPSFields(f)...)
	if len(errs) > 0 {
		parts := make([]string, len(errs))
		for i, e := range errs {
			parts[i] = "  - " + e
		}
		return vpsFields{}, "[pull-vps][ERR] VPS 参数校验未通过，已中止回填：\n" + strings.Join(parts, "\n") + "\n"
	}
	return f, ""
}

// validateVPSFields returns format errors in the Python check order.
func validateVPSFields(f vpsFields) []string {
	var errs []string
	if f.server != "" && (IsPlaceholder(f.server) || !ValidateHostOrDomain(f.server)) {
		errs = append(errs, "server 格式非法: "+f.server)
	}
	if f.portRaw != "" {
		n, aerr := strconv.Atoi(f.portRaw)
		if !isASCIIDigits(f.portRaw) || aerr != nil || n < 1 || n > 65535 {
			errs = append(errs, "port 超出 1..65535 范围: "+f.portRaw)
		}
	}
	if f.uuid != "" && (IsPlaceholder(f.uuid) || !uuidRe.MatchString(f.uuid)) {
		errs = append(errs, "uuid 不符合标准 UUID 格式")
	}
	if f.pub != "" && (IsPlaceholder(f.pub) || !pubkeyRe.MatchString(f.pub)) {
		errs = append(errs, "public_key 不符合 X25519 Base64 公钥格式")
	}
	if f.sid != "" && (IsPlaceholder(f.sid) || !shortIDRe.MatchString(f.sid) || len(f.sid)%2 != 0) {
		errs = append(errs, "short_id 必须为 2~16 位偶数长度十六进制字符串")
	}
	if f.sni != "" && (IsPlaceholder(f.sni) || pyHasSpace(f.sni) || strings.Contains(f.sni, "://") ||
		strings.ContainsAny(f.sni, "/:") || !ValidateHostOrDomain(f.sni)) {
		errs = append(errs, "sni 域名格式非法: "+f.sni)
	}
	return errs
}

// rewriteVPSNodeBlock replaces the six attributes in place and appends any
// missing ones right after the last attribute line.
func rewriteVPSNodeBlock(block []string, updates map[string]string) []string {
	var newBlock []string
	seen := map[string]bool{}
	lastAttrPos := -1
	for j, line := range block {
		re, prefix := nodeAttrRe, "    "
		if j == 0 {
			re = firstAttrRe
		}
		m := re.FindStringSubmatch(line)
		switch {
		case m != nil && updates[m[2]] != "":
			if j == 0 {
				prefix = m[1]
			}
			seen[m[2]] = true
			newBlock = append(newBlock, prefix+m[2]+": "+updates[m[2]])
		default:
			newBlock = append(newBlock, line)
		}
		if j == 0 || m != nil {
			lastAttrPos = len(newBlock) - 1
		}
	}
	var missing []string
	for _, k := range []string{"server", "port", "uuid", "sni", "public_key", "short_id"} {
		if !seen[k] {
			missing = append(missing, "    "+k+": "+updates[k])
		}
	}
	if len(missing) == 0 {
		return newBlock
	}
	insertAt := len(newBlock)
	if lastAttrPos >= 0 {
		insertAt = lastAttrPos + 1
	}
	merged := make([]string, 0, len(newBlock)+len(missing))
	merged = append(merged, newBlock[:insertAt]...)
	merged = append(merged, missing...)
	merged = append(merged, newBlock[insertAt:]...)
	return merged
}

// writeVPSSecrets self-checks the rendered text, backs up the live file and
// renames the new file into place. ok=false carries the failure Result.
func writeVPSSecrets(secretsPath, bakPath, rendered string) (Result, bool) {
	tmpPath, werr := WritePrivateTempText(secretsPath, rendered, "tmp")
	if werr != nil {
		return Result{ErrText: werr.Error() + "\n", Code: 1}, false
	}
	bakTmp := ""
	defer func() {
		for _, p := range []string{bakTmp, tmpPath} {
			if p != "" {
				_ = os.Remove(p)
			}
		}
	}()
	if _, perr := ParseSecretsYAML(tmpPath); perr != nil {
		return Result{ErrText: fmt.Sprintf("[pull-vps][ERR] 自检失败，已中止写入: %s\n", perr.Error()), Code: 1}, false
	}
	bakTmp, werr = copyToPrivateTemp(secretsPath, bakPath, "baktmp")
	if werr != nil {
		return Result{ErrText: werr.Error() + "\n", Code: 1}, false
	}
	if err := os.Rename(bakTmp, bakPath); err != nil {
		return Result{ErrText: err.Error() + "\n", Code: 1}, false
	}
	bakTmp = ""
	if err := os.Rename(tmpPath, secretsPath); err != nil {
		return Result{ErrText: err.Error() + "\n", Code: 1}, false
	}
	tmpPath = ""
	return Result{}, true
}

func decodeJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errNotJSONObject
	}
	return obj, nil
}

var errNotJSONObject = fmt.Errorf("not a json object")

func pyScalarStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		if x {
			return "True"
		}
		return "False"
	case nil:
		return "None"
	}
	return fmt.Sprint(v)
}
