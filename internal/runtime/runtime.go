// Package runtime implements the read-only status/audit/snapshots logic and
// returns plain JSON-able Go values. It performs no I/O to stdout/stderr and
// does no redaction of fixed/validated fields beyond the detail/method/tx
// strings (all I/O is in surface).
package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/redact"
)

func nowUTC() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05Z")
}

func clean(s string) string { return redact.StripCRLF(s) }

func redacted(s string) string { return redact.StripCRLF(redact.Redact(s)) }

func strOrNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}

var (
	reGen = regexp.MustCompile(`^gen-[A-Za-z0-9._-]{1,128}$`)
	reTS  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$`)
)

func txPhaseValue(v string) string {
	if policy.TxPhaseValues[v] {
		return v
	}
	return redact.Redacted
}

func txGenerationValue(v string) string {
	if reGen.MatchString(v) {
		return v
	}
	return redact.Redacted
}

func txUpdatedValue(v string) string {
	if reTS.MatchString(v) {
		return v
	}
	return redact.Redacted
}

func txSafe(cfg platform.Config, field string) string {
	v := cfg.TXField(field)
	if v == "" {
		return ""
	}
	switch field {
	case "phase":
		return txPhaseValue(v)
	case "generation_id":
		return txGenerationValue(v)
	case "updated_at_utc":
		return txUpdatedValue(v)
	default:
		return redact.Redacted
	}
}

func uciFlagValue(v string) string {
	if policy.UCIFlagValues[v] {
		return v
	}
	return ""
}

func uciCoreTypeValue(v string) string {
	if policy.UCICoreTypeValues[v] {
		return v
	}
	return ""
}

func uciOperationModeValue(v string) string {
	if policy.UCIOperationModeVals[v] {
		return v
	}
	return ""
}

func uciMixedPortValue(v string) string {
	if v == "" {
		return ""
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return ""
		}
	}
	n := 0
	for _, r := range v {
		n = n*10 + int(r-'0')
	}
	if n >= 1 && n <= 65535 {
		return v
	}
	return ""
}

// §20 state codes (v1.4 S1 P3). Every state object keeps its legacy Chinese
// `state` string byte for byte (luci-app-homenet 1.0.0-22 and homenet-web
// read it) and gains an ASCII code in the additive result envelope instead.
// stateText pairs the two so they cannot drift apart.
type stateText struct{ zh, code string }

var (
	stUnknown       = stateText{"未知", "unknown"}
	stConfigured    = stateText{"已配置", "configured"}
	stNotConfigured = stateText{"未配置", "not_configured"}
	stLoaded        = stateText{"已加载", "loaded"}
	stNotLoaded     = stateText{"未加载", "not_loaded"}
	stRunning       = stateText{"运行中", "running"}
	stFailed        = stateText{"失败", "failed"}
	stNotRunning    = stateText{"未运行", "not_running"}
)

// statusWarnings collects the status warnings[] ids in emission order.
type statusWarnings []string

func (w *statusWarnings) add(id string) { *w = append(*w, id) }

func (w statusWarnings) array() []any {
	arr := make([]any, 0, len(w))
	for _, id := range w {
		arr = append(arr, id)
	}
	return arr
}

// statusCodes collects the §20 state code per status block.
type statusCodes map[string]string

func (c statusCodes) set(block string, st stateText) { c[block] = st.code }

func configObject(cfg platform.Config, auditCfg, pid string, hasPid bool, c statusCodes) map[string]any {
	ocPresent := isDir(cfg.OpenClashDir)
	secrets := filepath.Join(cfg.OpenClashDir, "sec_providers", "secrets.yaml")
	secretsPresent := isRegular(secrets)
	secretsMode := ""
	if fi, err := os.Stat(secrets); err == nil {
		secretsMode = modeString(fi)
	}
	cfgState := stUnknown
	if isRegular(auditCfg) {
		cfgState = stConfigured
	} else if ocPresent {
		cfgState = stNotConfigured
	}
	loadedState := stUnknown
	if hasPid && cfg.CoreConfigMatch(pid, auditCfg) {
		loadedState = stLoaded
	} else if hasPid {
		loadedState = stUnknown
	} else if ocPresent {
		loadedState = stNotLoaded
	}
	c.set("config", cfgState)
	c.set("config_loaded", loadedState)
	return map[string]any{
		"openclash_dir":   clean(cfg.OpenClashDir),
		"present":         ocPresent,
		"state":           cfgState.zh,
		"config_path":     strOrNull(clean(auditCfg)),
		"loaded_config":   clean(cfg.LoadedConfig),
		"loaded_state":    loadedState.zh,
		"secrets_present": secretsPresent,
		"secrets_mode":    strOrNull(clean(secretsMode)),
		"source":          "uci+filesystem+proc",
	}
}

func runtimeObject(cfg platform.Config, pid string, hasPid bool, c statusCodes) map[string]any {
	enable := cfg.UCIGet("enable")
	runtimeState := stUnknown
	age := ""
	if hasPid {
		runtimeState = stRunning
		if a, ok := cfg.ProcessAge(pid); ok {
			age = a
		}
	} else if enable == "1" {
		runtimeState = stFailed
	} else if enable != "" {
		runtimeState = stNotRunning
	}
	c.set("runtime", runtimeState)
	return map[string]any{
		"state":          runtimeState.zh,
		"pid":            strOrNull(pid),
		"uptime_seconds": strOrNull(age),
		"source":         "proc",
	}
}

func memoryObject(cfg platform.Config, w *statusWarnings, c statusCodes) map[string]any {
	memTotal, memAvail, memOK := cfg.Meminfo()
	memState := stUnknown
	if memOK {
		memState = stLoaded
	} else {
		w.add("meminfo_unavailable")
	}
	c.set("memory", memState)
	return map[string]any{
		"state":        memState.zh,
		"total_kb":     strOrNull(memTotal),
		"available_kb": strOrNull(memAvail),
		"source":       clean(cfg.MeminfoPath),
	}
}

func oomObject(cfg platform.Config, w *statusWarnings, c statusCodes) map[string]any {
	oomCount := ""
	oomState := stUnknown
	if commandExists("dmesg") {
		if n, ok := cfg.OOMCount(); ok {
			oomCount = n
			oomState = stLoaded
		}
	}
	if oomCount == "" {
		w.add("dmesg_unavailable")
	}
	c.set("oom", oomState)
	return map[string]any{
		"state":  oomState.zh,
		"count":  strOrNull(oomCount),
		"source": "dmesg",
	}
}

func uciObject(cfg platform.Config) map[string]any {
	return map[string]any{
		"enable":         strOrNull(uciFlagValue(cfg.UCIGet("enable"))),
		"smart_enable":   strOrNull(uciFlagValue(cfg.UCIGet("smart_enable"))),
		"core_type":      strOrNull(uciCoreTypeValue(cfg.UCIGet("core_type"))),
		"operation_mode": strOrNull(uciOperationModeValue(cfg.UCIGet("operation_mode"))),
		"mixed_port":     strOrNull(uciMixedPortValue(cfg.UCIGet("mixed_port"))),
	}
}

func txObject(cfg platform.Config, w *statusWarnings, c statusCodes) map[string]any {
	txPresent := isRegular(cfg.TXState)
	pendingPresent := exists(cfg.Pending)
	txState := stUnknown
	phase, generation, updated := "", "", ""
	if txPresent {
		phase = txSafe(cfg, "phase")
		generation = txSafe(cfg, "generation_id")
		updated = txSafe(cfg, "updated_at_utc")
		if phase != "" || generation != "" {
			txState = stLoaded
		} else {
			w.add("tx_state_unreadable")
		}
	}
	c.set("tx", txState)
	return map[string]any{
		"state_present":   txPresent,
		"pending_present": pendingPresent,
		"state":           txState.zh,
		"phase":           strOrNull(phase),
		"generation_id":   strOrNull(generation),
		"updated_at_utc":  strOrNull(updated),
		"history_proven":  false,
		"source":          clean(cfg.TXState),
	}
}

// Status builds the status JSON object (envelope excluded; surface adds ok/
// schema_version/method/source/collected_at). Warning order is preserved:
// uci_unavailable, meminfo_unavailable, dmesg_unavailable, tx_state_unreadable.
// The second return value is the §20 state code per block (config,
// config_loaded, runtime, memory, oom, tx) for the additive envelope.
func Status(cfg platform.Config) (map[string]any, map[string]string) {
	var w statusWarnings
	c := statusCodes{}
	auditCfg := cfg.ResolveAuditConfig()
	pid, hasPid := cfg.FindCorePID()
	config := configObject(cfg, auditCfg, pid, hasPid, c)
	if !commandExists("uci") {
		w.add("uci_unavailable")
	}
	rt := runtimeObject(cfg, pid, hasPid, c)
	mem := memoryObject(cfg, &w, c)
	oom := oomObject(cfg, &w, c)
	tx := txObject(cfg, &w, c)
	return map[string]any{
		"config":   config,
		"runtime":  rt,
		"memory":   mem,
		"oom":      oom,
		"uci":      uciObject(cfg),
		"tx":       tx,
		"warnings": w.array(),
		"env":      EnvSummary(cfg.EnvCheckCache, time.Now()),
	}, c
}

func modeString(fi os.FileInfo) string {
	// Permission bits in octal, matching stat -c '%a' (e.g. "600", "755").
	return fmt.Sprintf("%o", fi.Mode().Perm())
}

func isDir(p string) bool { fi, err := os.Stat(p); return err == nil && fi.IsDir() }
func isRegular(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}
func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func commandExists(name string) bool {
	return platform.CommandExists(name)
}
