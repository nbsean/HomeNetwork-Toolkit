package policy

import (
	"os"
	"strings"
)

// Endpoints is the parsed resolve_runtime_endpoints result (G3 native probe).
type Endpoints struct {
	CtrlCfg, CtrlCls, CtrlConnectHost string
	CtrlPort                          int
	CtrlWildcard                      bool
	MixedBindCfg, MixedCls            string
	MixedConnectHost                  string
	MixedPort                         int
	Secret, ProxyAuth                 string
}

// ResolveEndpoints is the native-API twin of `__engine resolve-endpoints`:
// same validation order and error tokens, returned as a struct.
func ResolveEndpoints(cfgPath string) (Endpoints, string) {
	st, err := os.Stat(cfgPath)
	if err != nil || !st.Mode().IsRegular() {
		return Endpoints{}, "runtime_config_unreadable"
	}
	root, err := LoadRuntimePolicyFile(cfgPath)
	if err != nil {
		return Endpoints{}, "yaml_invalid"
	}
	var doc any
	if err := root.Decode(&doc); err != nil {
		return Endpoints{}, "yaml_invalid"
	}
	m, ok := doc.(map[string]any)
	if !ok {
		return Endpoints{}, "yaml_invalid"
	}
	spec, reason := parseEndpointSpec(m)
	if reason != "" {
		return Endpoints{}, reason
	}
	ep := Endpoints{
		CtrlCfg: spec.ec, CtrlCls: spec.ecCls, CtrlConnectHost: spec.ecConn, CtrlPort: spec.ecPort,
		CtrlWildcard: spec.ecCls == "wildcard",
		MixedBindCfg: spec.ba, MixedCls: spec.baCls, MixedConnectHost: spec.baConn, MixedPort: spec.mp,
		ProxyAuth: spec.authCred,
	}
	if spec.secOK {
		ep.Secret = spec.sec
	}
	return ep, ""
}

// URLHost mirrors the probe heredoc `urlsplit(url).hostname or
// "www.gstatic.com"`; ok=false when urlsplit would raise (bash then gets "").
func URLHost(raw string) (string, bool) {
	h, ok := pyURLHostname(raw)
	if !ok {
		return "", false
	}
	if h == "" {
		h = "www.gstatic.com"
	}
	return h, true
}

// URLQuote mirrors urllib.parse.quote(text, safe="").
func URLQuote(text string) string { return pyQuoteSafeNone(text) }

// CurlProxyUserLine mirrors the probe heredoc
// `f"proxy-user = {json.dumps(s)}"` (curl -K - config line, stdin only).
func CurlProxyUserLine(auth string) string { return "proxy-user = " + pyJSONQuoteASCII(auth) }

// LandingNode is one landing node with its role (direct|relay).
type LandingNode struct{ Role, Name string }

// ListNodes is the native twin of `__engine list-nodes`.
func ListNodes(path string) []LandingNode {
	var out []LandingNode
	for _, n := range listNodeEntries(path) {
		role := "direct"
		if n.relay {
			role = "relay"
		}
		if n.name != "" {
			out = append(out, LandingNode{role, n.name})
		}
	}
	return out
}

// ControllerSecret returns secrets.yaml controller_secret when usable
// (non-empty, no <INPUT_ placeholder, no CR/LF), mirroring the bash heredoc.
func ControllerSecret(secretsPath string) string {
	data, err := ParseSecretsYAMLStrict(secretsPath, false)
	if err != nil || data == nil {
		return ""
	}
	sec := data.ControllerSecret
	if sec == "" || strings.Contains(sec, "<INPUT_") || strings.ContainsAny(sec, "\r\n") {
		return ""
	}
	return sec
}

// VerifyRuntimePolicy is the native twin of `__engine verify-runtime-policy`
// (args in the same ARGV order); drift detail is in Result.ErrText.
func VerifyRuntimePolicy(args []string) Result { return cmdVerifyRuntimePolicy(args) }

// CreateSnapshot / SafeRestore / staging helpers: native twins of the engine
// subcommands so txn never round-trips through a subprocess.
func CreateSnapshot(backupDir, snapRoot, ocDir string, minFreeMiB int, targetCfg, landing, highRisk, rule, secrets, restoreRoot string) Result {
	return cmdCreateSnapshot(backupDir, snapRoot, ocDir, minFreeMiB, targetCfg, landing, highRisk, rule, secrets, restoreRoot)
}

func SafeRestore(backupDir, archive, restoreRoot string, dryRun, requireManifest bool) Result {
	return cmdSafeRestore(backupDir, archive, restoreRoot, dryRun, requireManifest)
}

func StagingVerify(stagingDir, secrets, targetCfg, landing, highRisk, rule string) Result {
	return cmdStagingVerify(stagingDir, secrets, targetCfg, landing, highRisk, rule)
}

func StagingPromote(stagingDir, secrets, targetCfg, landing, highRisk, rule string) Result {
	return cmdStagingPromote(stagingDir, secrets, targetCfg, landing, highRisk, rule)
}

func StagingCleanup(stagingDir, genID string) Result { return cmdStagingCleanup(stagingDir, genID) }

func TxWriteState(statePath, snapBase, genID, phase, note string) Result {
	return cmdTxWriteState(statePath, snapBase, genID, phase, note)
}
