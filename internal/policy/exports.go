package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// Result is one engine operation's exact process result (stdout text,
// stderr text, exit code); the surface layer only writes these buffers.
type Result struct {
	OutText string
	ErrText string
	Code    int
}

// Endpoints is the parsed runtime endpoint set of a running config (native
// probe): controller and mixed port, their connect hosts, secret and proxy
// authentication.
type Endpoints struct {
	CtrlCfg, CtrlCls, CtrlConnectHost string
	CtrlPort                          int
	CtrlWildcard                      bool
	MixedBindCfg, MixedCls            string
	MixedConnectHost                  string
	MixedPort                         int
	Secret, ProxyAuth                 string
}

// ResolveEndpoints parses a running config's endpoints (same validation
// order and error tokens as the probe has always used).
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

// URLHost is the probe URL host (www.gstatic.com when empty); ok=false when
// the URL cannot be split.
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

// URLQuote percent-encodes every byte outside the unreserved set.
func URLQuote(text string) string { return pyQuoteSafeNone(text) }

// CurlProxyUserLine is the `curl -K -` config line for proxy auth (stdin
// only, never argv).
func CurlProxyUserLine(auth string) string {
	b, _ := json.Marshal(auth)
	return "proxy-user = " + string(b)
}

// ControllerHeader and ProxyConfig are passed only over curl's stdin.
// Preserve the blank header line when the controller has no secret.
func (e *Endpoints) ControllerHeader() string {
	if e.Secret == "" {
		return "\n"
	}
	return "Authorization: Bearer " + e.Secret + "\n"
}

func (e *Endpoints) ProxyConfig() []byte {
	if e.ProxyAuth == "" {
		return nil
	}
	return []byte(CurlProxyUserLine(e.ProxyAuth) + "\n")
}

func (e *Endpoints) HasMixed() bool {
	return e.MixedConnectHost != "" && e.MixedPort > 0 && e.MixedPort <= 65535
}

// CreateSnapshot archives the managed set (UCI openclash + the live config)
// and registers it only after a full manifest dry-run restore succeeds.
func CreateSnapshot(backupDir, snapRoot, ocDir string, minFreeMiB int, liveCfg, restoreRoot string) Result {
	return cmdCreateSnapshot(backupDir, snapRoot, ocDir, minFreeMiB, restoreRoot, liveCfg)
}

// SafeRestore verifies and restores (or dry-runs) a snapshot archive.
func SafeRestore(backupDir, archive, restoreRoot string, dryRun bool) Result {
	return cmdSafeRestore(backupDir, archive, restoreRoot, dryRun)
}

// TxWriteState writes tx-state.json (0600, atomic).
func TxWriteState(statePath, snapBase, genID, phase, note string) Result {
	b, _ := json.Marshal(map[string]any{
		"schema_version": 1, "snapshot": snapBase, "generation_id": genID, "phase": phase, "note": note,
		"updated_at_utc": time.Now().UTC().Format("2006-01-02T15:04:05.000000+00:00"),
	})
	if err := AtomicWriteText(statePath, string(b)+"\n", 0o600); err != nil {
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	return Result{}
}

func mustAbs(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return a
}

func lexists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}
