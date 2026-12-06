// SPDX-License-Identifier: GPL-3.0-or-later

package surface

import (
	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

// v1.6.0 PR C: `homenet adopt inspect|preview [--config <path>]`. Both are
// read-only: inspect prints the counts, preview the full redacted report
// (the same body adopt_preview returns). Neither prints the intent plan or
// any credential; output goes through the redacting CLI writer.

func cmdAdopt(c *cli, args []string) int {
	sub := argOr(args, 0, "")
	switch { // v1.6.0 PR D
	case sub == "apply" && len(args) == 3 && args[1] == "--confirm" && args[2] != "":
		return cliAdoptRun(c, args[2])
	case sub == "restore" && len(args) == 1:
		return cliAdoptRun(c, "")
	case sub == "apply" || sub == "restore":
		return cliAdoptUsage(c)
	}
	cfg := ""
	switch {
	case len(args) == 1:
	case len(args) == 3 && args[1] == "--config" && args[2] != "":
		cfg = args[2]
	default:
		return cliAdoptUsage(c)
	}
	if sub != "inspect" && sub != "preview" {
		return cliAdoptUsage(c)
	}
	in, code := readAdoptInput(cfg)
	if code != "" {
		return cliIntentEmit(c, map[string]any{"ok": false, "code": code}, 1)
	}
	ad := compiler.Adopt(in)
	if len(ad.Errors) > 0 {
		return cliIntentEmit(c, map[string]any{"ok": false, "code": codeValidation, "errors": capErrors(ad.Errors)}, 1)
	}
	if sub == "inspect" { // counts only: the itemised sections are dropped
		for _, k := range []string{"subscriptions", "rule_sets", "rules", "groups", "listeners", "uci_diff"} {
			delete(ad.Report, k)
		}
	}
	ad.Report["ok"] = true
	return cliIntentEmit(c, ad.Report, 0)
}

func cliAdoptUsage(c *cli) int {
	c.err("用法: homenet adopt inspect|preview [--config <路径>] | adopt apply --confirm <预览确认码> | adopt restore")
	return 1
}
