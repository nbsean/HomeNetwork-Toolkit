package runtime

import (
	"context"
)

// PolicyEnv is the runtime policy seam set (Smart gate).
type PolicyEnv struct {
	Probe            ProbeEnv
	OpenClashDir     string
	SecDir           string
	RuntimeCoreSmart string // RUNTIME_CORE_SMART
}

const driftPrefix = "RUNTIME_POLICY_DRIFT: "

func (v PolicyEnv) uciOr(ctx context.Context, key, def string) string {
	if s, ok := v.Probe.uciGet(ctx, key); ok {
		return s
	}
	return def
}

// SmartAllowed is the Smart gate (RUNTIME_CORE_SMART override, else UCI
// core_type=Smart | smart_enable=1 | auto_smart_switch=1) for the v4 check.
func (v PolicyEnv) SmartAllowed(ctx context.Context) bool { return v.smartAllowed(ctx) == "1" }

func (v PolicyEnv) smartAllowed(ctx context.Context) string {
	switch v.RuntimeCoreSmart {
	case "1":
		return "1"
	case "0":
		return "0"
	}
	if v.Probe.look("uci") == "" {
		return "0"
	}
	ct := v.uciOr(ctx, "openclash.config.core_type", "")
	se := v.uciOr(ctx, "openclash.config.smart_enable", "")
	ass := v.uciOr(ctx, "openclash.config.auto_smart_switch", "")
	if ct == "Smart" || se == "1" || ass == "1" {
		return "1"
	}
	return "0"
}
