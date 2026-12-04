package txn

import (
	"context"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// ProbeEnv builds the runtime probe seams from the CLI env. inApply mirrors
// _HOMENET_IN_APPLY (process-internal, never from the environment).
func (e *Engine) ProbeEnv(inApply bool) runtime.ProbeEnv {
	return runtime.ProbeEnv{
		Locate: runtime.LocateEnv{
			OpenClashDir:     e.Env.OpenClashDir,
			CoreBin:          e.Env.CoreBin,
			RuntimeActiveCfg: e.Env.RuntimeActiveCfg,
			RuntimeProcCmd:   e.Env.RuntimeProcCmd,
			ProcRoot:         e.Env.RuntimeProcRoot,
			ProbeServiceSet:  e.Env.ProbeServiceCmd != "",
		},
		Run:             e.Run,
		SecretsFile:     e.Env.SecretsFile,
		LandingFile:     e.Env.LandingFile,
		ProbeURL:        e.Env.ProbeURL,
		ProbeCurlBin:    e.Env.ProbeCurlBin,
		ProbeServiceCmd: e.Env.ProbeServiceCmd,
		NodeRetries:     e.Env.NodeProbeRetries,
		Attempts:        e.Env.ProbeAttempts,
		DatapathVerify:  e.Env.ProbeDatapathVerify,
		InApply:         inApply,
		V4:              e.v4 != nil,
		NoSubs:          e.v4 != nil && len(e.v4Airports()) == 0,
		Log:             e.Log,
		Warn:            e.Warn,
		Sleep:           func(s int) { e.sleep(context.Background(), s) },
		Look:            e.Look,
		Attrib: func(chain []string, ps []any) {
			e.Attribution = map[string]any{"egress_chain": chain, "providers": ps, "restored_snapshot": e.tx.snapBase}
		},
	}
}

// v4Airports is the `airports` list of the bound v4 intent (nil outside v4;
// empty in the B2 pure self-hosted mode).
func (e *Engine) v4Airports() []any {
	if e.v4 == nil {
		return nil
	}
	a, _ := e.v4.mode.Intent.Doc["airports"].([]any)
	return a
}

// probePhase ports the PROBING subshell (homenet:2670-2681): wait for
// readiness, probe_connectivity (fail → 11), verify_runtime_policy against
// the probe-locked identity (fail → 12). 11/12 never leave txn.
func (e *Engine) probePhase(ctx context.Context) int {
	p := e.ProbeEnv(true)
	cfg := e.liveCfg()
	if e.v4 != nil {
		p.LandingFile = ""
	}
	p.WaitReady(ctx, cfg, e.Env.ApplySettleSecs, e.Env.ApplyReadyTimeout)
	probe := e.Probe
	if probe == nil {
		probe = p.ProbeConnectivity
	}
	id, ok := probe(ctx, cfg)
	if !ok {
		return probeFailed
	}
	if ctx.Err() != nil {
		return probeFailed
	}
	verify := e.Verify
	if verify == nil && e.v4 != nil {
		verify = e.v4VerifyPolicy
	}
	if verify == nil {
		v := runtime.PolicyEnv{Probe: p, OpenClashDir: e.Env.OpenClashDir, SecDir: e.Env.SecDir, RuntimeCoreSmart: e.Env.RuntimeCoreSmart}
		verify = v.VerifyRuntimePolicy
	}
	if !verify(ctx, cfg, id) {
		return policyFailed
	}
	return 0
}
