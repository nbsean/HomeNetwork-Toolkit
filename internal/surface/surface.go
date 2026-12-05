// Package surface is the process entry point and the only package allowed to
// write to stdout/stderr. It dispatches rpcd (installed or __rpcd test mode),
// __task-run, __engine and the native CLI, and it owns the JSON envelope, the
// stdin drain limit and the single-write stdout discipline.
package surface

import (
	"encoding/json"
	"os"
	"runtime/debug"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/redact"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// rpcdPath is the literal argv[0] used when rpcd invokes the handler via its
// /usr/libexec/rpcd/homenet symlink.
const rpcdPath = "/usr/libexec/rpcd/homenet"

// Main dispatches on argv (blueprint §1.1, first match wins). It returns the
// process exit code. Each mode sets its own memory limit exactly once
// (ruling C.6): rpcd 24 MiB here; __task-run, __engine and the CLI 64 MiB in
// their entry functions.
func Main(args []string) int {
	switch {
	case len(args) > 0 && args[0] == rpcdPath:
		debug.SetMemoryLimit(24 << 20)
		return rpcdMain(args[1:])
	case len(args) > 1 && args[1] == "__rpcd":
		debug.SetMemoryLimit(24 << 20)
		return rpcdMain(args[2:])
	case len(args) > 1 && args[1] == "__task-run":
		return taskRunMain(args[2:])
	case len(args) > 1 && args[1] == "__engine":
		return engineMain(args[2:])
	}
	var rest []string
	if len(args) > 1 {
		rest = args[1:]
	}
	return cliMain(rest)
}

func rpcdMain(args []string) int {
	if len(args) == 0 {
		return emitError("", "E_USAGE", "usage: homenet list|call <method>")
	}
	switch args[0] {
	case "list":
		sig := rpcdSignatures()
		for k, v := range cfgSignatures() {
			sig[k] = v
		}
		for k, v := range reportSignatures() {
			sig[k] = v
		}
		for k, v := range inboundSignatures() {
			sig[k] = v
		}
		for k, v := range nezhaSignatures() {
			sig[k] = v
		}
		for k, v := range vpsDeploySignatures() { // T-C V2-5
			sig[k] = v
		}
		for k, v := range webSignatures() { // v1.5.0 PR L
			sig[k] = v
		}
		for k, v := range adoptSignatures() { // v1.6.0 PR C
			sig[k] = v
		}
		return writeJSON(sig)
	case "call":
		if len(args) < 2 {
			return emitError("", "E_USAGE", "usage: homenet call <method>")
		}
		method := args[1]
		switch {
		case method == "status" || method == "audit" || method == "snapshots":
			drainStdin()
			return callMethod(method)
		case method == "task_status":
			return callTaskStatus()
		case method == vpsDeployMethod: // T-C V2-5: typed parameters + secret pipe
			return callVPSDeploy()
		case method == vpsCleanupMethod || method == vpsRenewMethod: // B4, B3b: same typed parameters + secret pipe
			return callVPSTask(method)
		case isTaskMethod(method):
			return callTaskStart(method)
		case isCfgMethod(method):
			return callCfg(method)
		default:
			return emitError(method, "E_USAGE", "unsupported method")
		}
	default:
		return emitError(args[0], "E_USAGE", "usage: homenet list|call <method>")
	}
}

// drainStdin consumes at most 64 KiB then discards up to a further 1 MiB so a
// hostile/garbage stdin can never block the read-only handler.
func drainStdin() {
	const limit = 64*1024 + 1024*1024
	buf := make([]byte, 64*1024)
	total := 0
	for total < limit {
		n, err := os.Stdin.Read(buf)
		total += n
		if err != nil || n == 0 {
			return
		}
	}
}

func callMethod(method string) int {
	cfg := platform.Load()
	var body map[string]any
	errCode := ""

	switch method {
	case "status":
		body = runtime.Status(cfg)
	case "audit":
		body = runtime.Audit(cfg)
	case "snapshots":
		body, errCode = runtime.Snapshots(cfg)
	}

	if errCode != "" {
		emitError(method, errCode, "snapshot directory unavailable")
		return 0
	}

	out := map[string]any{
		"ok":             true,
		"schema_version": policy.SchemaVersion,
		"method":         method,
		"source":         policy.Source,
		"collected_at":   nowUTC(),
	}
	for k, v := range body {
		out[k] = v
	}
	if method == "status" {
		addContract(out, statusCapabilities()) // B4 contract + B1 contract_max / capabilities (rpcd_ro_contract.go)
	}
	return writeJSON(out)
}

func emitError(method, code, detail string) int {
	writeJSON(map[string]any{
		"ok":             false,
		"schema_version": policy.SchemaVersion,
		"method":         redact.StripCRLF(redact.Redact(method)),
		"error":          code,
		"detail":         redact.StripCRLF(redact.Redact(detail)),
	})
	return 1
}

// v1.6.0 byte budget: kept out of line (called from many sites; inlining
// copies cost several KiB of router binary).
//
//go:noinline
func writeJSON(v map[string]any) int {
	addEnvelope(v) // §20 additive envelope (rpcd_ro_envelope.go); no-op without "ok"
	b, err := json.Marshal(v)
	if err != nil {
		return 1
	}
	os.Stdout.Write(b)
	os.Stdout.WriteString("\n")
	return 0
}

func nowUTC() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05Z")
}
