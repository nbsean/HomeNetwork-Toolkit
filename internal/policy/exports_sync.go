package policy

import (
	"io"
	"strings"
)

// Native twins of the engine subcommands cmd_sync chains (homenet:298-407),
// so txn.Engine.Sync never round-trips through `__engine` subprocesses.
// Each returns the exact Result of the subcommand (OutText/ErrText/Code).

// RuleSource is one gist-plan line: <name>\t<url>.
type RuleSource struct{ Name, URL string }

// GistPlan is `__engine gist-plan <secrets>`. On success Sources mirrors the
// tab-separated stdout lines that bash reads with `IFS=$'\t' read`.
func GistPlan(secretsPath string) (Result, []RuleSource) {
	res := cmdGistPlan(secretsPath)
	if res.Code != 0 {
		return res, nil
	}
	var out []RuleSource
	for _, ln := range strings.Split(res.OutText, "\n") {
		name, url, _ := strings.Cut(ln, "\t")
		if name != "" && url != "" {
			out = append(out, RuleSource{name, url})
		}
	}
	return res, out
}

// SafeFetch is `__engine safe-fetch <secrets> <url> <out>` (PAT only via
// curl -K - stdin).
func SafeFetch(secretsPath, url, outPath string) Result {
	return cmdSafeFetch(secretsPath, url, outPath)
}

// MergeRules is `__engine merge-rules <secrets> <out> [-- | cands...]`.
func MergeRules(secretsPath, outPath string, candidates []string, dryRun bool) Result {
	return cmdMergeRules(secretsPath, candidates, outPath, dryRun)
}

// Render is `__engine render <secrets> <tpl> <landing_out> <cfg_out>`.
func Render(secretsPath, templatePath, landingOut, configOut string, dryRun bool) Result {
	return cmdRender(secretsPath, templatePath, landingOut, configOut, dryRun)
}

// ExportFull is `__engine export-full <secrets> <tpl> <out> [rules]`.
func ExportFull(secretsPath, templatePath, outPath, rulesFile string, dryRun bool) Result {
	return cmdExportFull(secretsPath, templatePath, outPath, rulesFile, dryRun)
}

// MergeInit is `__engine merge-init <example> <target>`.
func MergeInit(examplePath, targetPath string, dryRun bool) Result {
	return cmdMergeInit(examplePath, targetPath, dryRun)
}

// UpdateVPSNode is `__engine update-vps-node <secrets> <node> [--dry-run]`
// with the client-params JSON on stdin.
func UpdateVPSNode(stdin io.Reader, secretsPath, nodeName string, dryRun bool) Result {
	return cmdUpdateVPSNode(stdin, secretsPath, nodeName, dryRun)
}

// PortsInfo is the `__engine inspect-ports` result (doctor listen boundary).
type PortsInfo struct {
	ExternalController, BindAddress, DNSListen string
	SecretSet                                  bool
	SecretLen                                  int
	Ports                                      []int
}

// InspectPorts is the native twin of `__engine inspect-ports <cfg>`.
func InspectPorts(path string) PortsInfo {
	i := collectInspectPorts(path)
	return PortsInfo{i.ExternalController, i.BindAddress, i.DNSListen, i.SecretSet, i.SecretLen, i.Ports}
}

// StagingPublish is `__engine staging-publish` (8 positional args).
func StagingPublish(stagingDir, genID, secretsFile, templateFile, targetCfg, landingFile, highRiskFile, ruleSymlink string) Result {
	return cmdStagingPublish(stagingDir, genID, secretsFile, templateFile, targetCfg, landingFile, highRiskFile, ruleSymlink)
}
