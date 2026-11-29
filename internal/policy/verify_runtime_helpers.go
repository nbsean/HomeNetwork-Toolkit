package policy

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

var (
	encServerRe     = regexp.MustCompile(`(?i)^(https|tls|quic|h3)://`)
	wildcardSpaceRe = regexp.MustCompile(`[*?+,\s]`)
)

func driftFail(field string) Result {
	return Result{
		ErrText: "RUNTIME_POLICY_DRIFT: 生效运行配置与发布产物偏离（字段: " + field + "），触发回滚\n",
		Code:    1,
	}
}

func driftFields(fields []string) Result {
	uniq := make([]string, 0, len(fields))
	seen := map[string]bool{}
	for _, f := range fields {
		if !seen[f] {
			seen[f] = true
			uniq = append(uniq, f)
		}
	}
	return Result{
		ErrText: "RUNTIME_POLICY_DRIFT: 生效运行配置与发布产物偏离（字段: " + strings.Join(uniq, ",") + "），触发回滚\n",
		Code:    1,
	}
}

// --- YAML helpers -----------------------------------------------------------

// parseYAMLNode is the bounded entry point for runtime-policy documents
// (approved 4 MiB / 64-alias fail-closed limits). Auxiliary provider files use
// ParseRuntimePolicyWithLimit with the Ruby reference's 10 MiB ceiling.
func parseYAMLNode(raw []byte) (*yaml.Node, error) {
	return ParseRuntimePolicy(raw)
}

func yamlNodeValue(node *yaml.Node) any {
	if node == nil {
		return nil
	}
	n := node
	if n.Kind == yaml.DocumentNode {
		if len(n.Content) == 0 {
			return nil
		}
		n = n.Content[0]
	}
	switch n.Kind {
	case yaml.MappingNode:
		out := map[string]any{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode {
				continue
			}
			out[k.Value] = yamlNodeValue(n.Content[i+1])
		}
		return out
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			out = append(out, yamlNodeValue(c))
		}
		return out
	case yaml.ScalarNode:
		var v any
		if err := n.Decode(&v); err != nil {
			return n.Value
		}
		return v
	case yaml.AliasNode:
		return yamlNodeValue(n.Alias)
	}
	return nil
}

func collectASTDups(node *yaml.Node, path string, out *[]string) {
	if node == nil {
		return
	}
	n := node
	if n.Kind == yaml.DocumentNode {
		if len(n.Content) == 0 {
			return
		}
		n = n.Content[0]
	}
	if n.Kind != yaml.MappingNode {
		return
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode {
			continue
		}
		key := k.Value
		cur := key
		if path != "" {
			cur = path + "." + key
		}
		if seen[key] {
			*out = append(*out, "duplicate_key:"+cur)
		} else {
			seen[key] = true
		}
		v := n.Content[i+1]
		switch {
		case path == "" && (key == "dns" || key == "profile" || key == "sniffer" || key == "rule-providers" || key == "proxy-providers"):
			collectASTDups(v, cur, out)
		case path == "dns" && key == "nameserver-policy":
			collectASTDups(v, cur, out)
		case path == "sniffer" && key == "sniff":
			collectASTDups(v, cur, out)
		case path == "rule-providers" && key == "high_risk_custom":
			collectASTDups(v, cur, out)
		case path == "" && key == "proxy-groups" && v.Kind == yaml.SequenceNode:
			for idx, el := range v.Content {
				collectASTDups(el, fmt.Sprintf("proxy-groups[%d]", idx), out)
			}
		}
	}
}

func asMap(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

func asSlice(v any) ([]any, bool) {
	s, ok := v.([]any)
	return s, ok
}

func digMap(root map[string]any, keys ...string) (map[string]any, bool) {
	var cur any = root
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[k]
		if !ok {
			return nil, false
		}
	}
	return asMap(cur)
}

// sValue mirrors Ruby's to_s for YAML scalars.
func sValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	default:
		return fmt.Sprint(x)
	}
}

func isFalseClass(v any) bool { b, ok := v.(bool); return ok && !b }
func isTrueClass(v any) bool  { b, ok := v.(bool); return ok && b }

func asIntValue(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	}
	return 0, false
}

func stripList(vals []any) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		out = append(out, strings.TrimSpace(sValue(v)))
	}
	return out
}

func toStrings(vals []any) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		out = append(out, sValue(v))
	}
	return out
}

func listToStrings(v any) []string {
	arr, ok := asSlice(v)
	if !ok {
		return nil
	}
	return toStrings(arr)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func allIn(subset, superset []any) bool {
	set := map[any]bool{}
	for _, v := range superset {
		set[v] = true
	}
	for _, v := range subset {
		if !set[v] {
			return false
		}
	}
	return true
}

func stringSetDiff(a, b []string) []string {
	set := map[string]bool{}
	for _, v := range b {
		set[v] = true
	}
	out := make([]string, 0, len(a))
	for _, v := range a {
		if !set[v] {
			out = append(out, v)
		}
	}
	return out
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func normPolValue(v any) []string {
	if v == nil {
		return nil
	}
	if arr, ok := asSlice(v); ok {
		return stripList(arr)
	}
	return []string{strings.TrimSpace(sValue(v))}
}

func normRPPath(p, ocDir string) string {
	s := strings.TrimSpace(p)
	s = strings.TrimPrefix(s, "./")
	if ocDir != "" && strings.HasPrefix(s, ocDir+"/") {
		s = s[len(ocDir)+1:]
	}
	return s
}

// extractURLHost mirrors the Ruby helper: scheme://authority -> host (no port,
// brackets kept for IPv6).
func extractURLHost(u string) string {
	m := urlAuthorityRe.FindStringSubmatch(u)
	if m == nil {
		return ""
	}
	auth := m[1]
	hostport := auth
	if at := strings.IndexByte(auth, '@'); at >= 0 {
		hostport = auth[at+1:]
	}
	if hostport == "" {
		return ""
	}
	if strings.HasPrefix(hostport, "[") {
		end := strings.IndexByte(hostport, ']')
		if end < 0 {
			return ""
		}
		return hostport[1:end]
	}
	if i := strings.IndexByte(hostport, ':'); i >= 0 {
		return hostport[:i]
	}
	return hostport
}

var urlAuthorityRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://([^/?#]+)`)
