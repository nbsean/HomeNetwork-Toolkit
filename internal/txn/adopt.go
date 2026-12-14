// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/intent"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/vault"
)

// v1.6.0 PR D: adoption apply and restore (decisions D3 / D5 / 7).
//
// Adopt turns an existing OpenClash configuration into the v4 intent the
// operator signed (confirm = the preview report hash), then runs the normal
// v4 sync + apply transaction. Before any write it keeps a full
// pre-adoption backup; a failed apply undoes the adoption's own writes so
// the router is back on its own configuration. Network, firewall, wireless
// and dhcp options are never written; router_self_proxy is never written.

// AdoptReq is the adoption request (input read by the caller).
type AdoptReq struct {
	Input      compiler.AdoptInput
	Confirm    string
	SourcePath string // the active source config (backed up)
	Overwrite  string // OpenClash custom overwrite script path
	// CachePaths (v1.6.0): source provider name -> its cache path (from the
	// running copy); the adopted airports are seeded from them.
	CachePaths map[string]string
}

// adoptExtraUCI are written with the managed keys in the same commit (D5).
var adoptExtraUCI = [][2]string{{"enable_custom_dns", "0"}}

// AdoptReason is the machine reason of the last Adopt / AdoptRestore.
func (e *Engine) AdoptReason() string { return e.adoptReason }

func (e *Engine) adoptFail(reason, msg string) int {
	e.adoptReason = reason
	return e.fail(msg)
}

// Adopt runs the whole adoption under the engine lock.
func (e *Engine) Adopt(ctx context.Context, req AdoptReq) int {
	if e.nonRootRefused() {
		return e.adoptFail("not_root", "接管需要 root 权限")
	}
	if !e.acquireLock() {
		return ExitErr
	}
	ad := compiler.Adopt(req.Input)
	switch {
	case len(ad.Errors) > 0:
		return e.adoptFail("config_unparsable", "无法解析当前 OpenClash 配置，未做任何修改")
	case ad.Report["confirm"] != req.Confirm:
		e.Stale = true
		return e.adoptFail("stale_preview", "路由器配置与签核的预览不一致，请重新预览后再确认（未做任何修改）")
	case ad.Report["blockers"] != float64(0):
		return e.adoptFail("blockers", "预览中仍有阻断项，未做任何修改")
	case isFile(intent.Path(e.etcDir())) || isFile(vault.Path(e.etcDir())):
		return e.adoptFail("already_v4", "已存在 v4 意图配置，接管只用于尚未迁移的路由器")
	case isFile(e.backup("pending")) || isFile(e.backup("tx-state.json")):
		return e.adoptFail("pending_tx", "存在未完成事务，请先完成恢复")
	}
	dir, ok := e.adoptBackup(ctx, req)
	if !ok {
		return e.adoptFail("backup_failed", "接管前备份失败，未做任何修改")
	}
	e.Log("接管前备份: " + filepath.Base(dir))
	if code := e.adoptWrite(ad); code != "" {
		return e.adoptFail(code, "写入 v4 意图失败，已撤销")
	}
	if req.Overwrite != "" && isFile(req.Overwrite) {
		if os.Rename(req.Overwrite, req.Overwrite+".homenet-disabled") != nil {
			e.adoptUndo(ctx, req, dir)
			return e.adoptFail("hook_failed", "无法停用自定义覆写脚本，已撤销")
		}
	}
	seeds := map[string]string{}
	for id, name := range ad.Seeds {
		if p := req.CachePaths[name]; p != "" {
			seeds[id] = p
		}
	}
	e.Log("接管订阅缓存种子: " + strconv.Itoa(e.seedAdoptedCaches(seeds)) + "/" + strconv.Itoa(len(ad.Seeds)) + " 个上游订阅")
	e.adopting = true
	defer func() { e.adopting = false }()
	if code := e.Sync(ctx); code != ExitOK {
		e.adoptUndo(ctx, req, dir)
		return e.adoptFail("sync_failed", "v4 预检未通过，已撤销接管（路由器未改动）")
	}
	e.GenerationID = e.GenerationOut
	code := e.Apply(ctx)
	if v := e.invariantViolation(ctx, req.Input); v != "" {
		e.Warn("接管后关键开关异常: " + v)
		e.adoptReason = "invariant_violation"
		if code == ExitOK {
			return ExitRestoreF
		}
	}
	if code != ExitOK {
		e.adoptUndo(ctx, req, dir)
		if e.adoptReason == "" {
			e.adoptReason = "apply_failed"
		}
		return code
	}
	// decision 5: from now on restart-class applies on this router need an
	// explicit maintenance-window confirmation (hot reloads do not).
	_ = platform.WritePrivateFile(filepath.Join(e.etcDir(), "require-window"), []byte("1\n"))
	e.Log("接管完成: 已迁移到 v4 意图（备份 " + filepath.Base(dir) + "）")
	return ExitOK
}

// seedAdoptedCaches copies each adopted airport's source provider cache to
// proxy_provider/sub_<id>.yaml (timestamps kept, so the core refetches a
// stale cache at once and keeps a fresh one): the first v4 start has nodes
// without a cold download. Same cache validation as the LKG restore; only paths
// inside the OpenClash directory; a valid v4 cache is never overwritten.
// Best effort: returns the number seeded.
func (e *Engine) seedAdoptedCaches(seeds map[string]string) int {
	n := 0
	for id, p := range seeds {
		if !seedID(id) || strings.Contains(p, "..") {
			continue
		}
		if !filepath.IsAbs(p) {
			p = filepath.Join(e.Env.OpenClashDir, p)
		}
		if !strings.HasPrefix(p, e.Env.OpenClashDir+"/") {
			continue
		}
		dst := filepath.Join(e.providerDir(), providerFile(id))
		if _, _, _, why := readSeed(dst); why == "" {
			continue
		}
		b, fi, _, why := readSeed(p)
		if why != "" || os.MkdirAll(e.providerDir(), 0o700) != nil || platform.WritePrivateFile(dst, b) != nil {
			continue
		}
		_ = os.Chtimes(dst, platform.AccessTime(fi), fi.ModTime())
		n++
	}
	return n
}

func providerFile(id string) string { return "sub_" + id + ".yaml" }

// adoptBackup writes <backup>/adopt-<UTC>/ with the UCI exports, the
// source config, the overwrite script and a sha256 manifest.
func (e *Engine) adoptBackup(ctx context.Context, req AdoptReq) (string, bool) {
	dir := e.backup("adopt-" + time.Now().UTC().Format("20060102T150405Z"))
	if os.MkdirAll(dir, 0o700) != nil {
		return "", false
	}
	var man strings.Builder
	put := func(name string, b []byte) bool {
		if os.WriteFile(filepath.Join(dir, name), b, 0o600) != nil {
			return false
		}
		s := sha256.Sum256(b)
		man.WriteString(hex.EncodeToString(s[:]) + "  " + name + "\n")
		return true
	}
	for _, c := range []string{"openclash", "dhcp"} {
		out, _, code, err := e.Run.Run(ctx, "uci", []string{"export", c}, nil)
		if err != nil || code != 0 || !put("uci-"+c+".txt", out) {
			return dir, false
		}
	}
	src, err := platform.ReadRegularFile(req.SourcePath, 4<<20)
	if err != nil || !put("source.yaml", src) || !put("source.path", []byte(req.SourcePath+"\n")) {
		return dir, false
	}
	if req.Overwrite != "" && isFile(req.Overwrite) {
		b, err := platform.ReadRegularFile(req.Overwrite, 1<<20)
		if err != nil || !put("overwrite.sh", b) || !put("overwrite.path", []byte(req.Overwrite+"\n")) {
			return dir, false
		}
	}
	return dir, put("MANIFEST.sha256", []byte(man.String())) && writeMarker(e.backup("adopt-last"), filepath.Base(dir)) == nil
}

// adoptWrite stores the credentials then intent.json (revision 1).
func (e *Engine) adoptWrite(ad compiler.Adoption) string {
	dir := e.etcDir()
	if platform.EnsurePrivateDir(dir) != nil {
		return "write_failed"
	}
	release, err := intent.Lock(dir)
	if err != nil {
		return "write_failed"
	}
	defer release()
	for _, path := range []string{vault.Path(dir), intent.Path(dir)} {
		if ok, e := platform.RegularFileExists(path); e != nil || ok {
			return "already_v4"
		}
	}
	st := vault.New()
	now := time.Now().UTC().Format(time.RFC3339)
	for _, c := range ad.Creds {
		if st.Put(c.Ref, c.Cred, now) != nil {
			return "credential_invalid"
		}
	}
	res := intent.Validate(ad.Doc, st)
	if len(res.Errors) > 0 {
		return "intent_invalid"
	}
	a, err := st.Encode()
	if err != nil {
		return "write_failed"
	}
	b, err := intent.Encode(res.Doc, 1)
	if err != nil || platform.WritePrivatePair(vault.Path(dir), a, intent.Path(dir), b) != nil {
		return "write_failed"
	}
	return ""
}

// adoptUndo removes the adoption's own writes: intent + vault, the
// disabled overwrite script and the D5 UCI switches (the transaction already
// restored the managed keys from its snapshot when it ran).
func (e *Engine) adoptUndo(ctx context.Context, req AdoptReq, backup string) {
	dir := e.etcDir()
	_ = os.Remove(intent.Path(dir))
	_ = os.Remove(vault.Path(dir))
	_ = os.Remove(filepath.Join(dir, "require-window"))
	if req.Overwrite != "" && isFile(req.Overwrite+".homenet-disabled") && !isFile(req.Overwrite) {
		_ = os.Rename(req.Overwrite+".homenet-disabled", req.Overwrite)
	}
	if v, ok := req.Input.UCI["enable_custom_dns"]; ok {
		if e.uciGet(ctx, "openclash.config.enable_custom_dns") != v && e.uci(ctx, nil, "set", "openclash.config.enable_custom_dns="+v) {
			_ = e.uci(ctx, nil, "commit", "openclash")
		}
	}
	e.Log("已撤销接管写入（备份保留: " + filepath.Base(backup) + "）")
}

// invariantViolation re-reads the invariants after the cutover:
// router_self_proxy is never written (it must keep its value from before
// the adoption), enable_redirect_dns is a managed key (2), and on a router
// already in redirect mode 2 the dnsmasq servers are untouched.
func (e *Engine) invariantViolation(ctx context.Context, in compiler.AdoptInput) string {
	switch {
	case e.uciGet(ctx, "openclash.config.router_self_proxy") != in.UCI["router_self_proxy"]:
		return "router_self_proxy"
	case e.uciGet(ctx, "openclash.config.enable_redirect_dns") != "2":
		return "enable_redirect_dns"
	case in.UCI["enable_redirect_dns"] == "2" && len(strings.Fields(e.uciGet(ctx, "dhcp.@dnsmasq[0].server"))) != in.Hooks.DnsmasqServers:
		// with redirect mode 2 already in place the cutover must leave the
		// dnsmasq upstreams alone; moving from mode 1 (dnsmasq forwards to the
		// core) to 2 (firewall redirect) is OpenClash's own dnsmasq change,
		// so the count is not compared then (v2.0.0, rehearsal finding).
		return "dnsmasq_server"
	}
	return ""
}

// AdoptRestore puts the newest pre-adoption backup back: UCI openclash /
// dhcp imports, the source config, the overwrite script; removes the v4
// intent; restarts OpenClash once (maintenance window).
func (e *Engine) AdoptRestore(ctx context.Context) int {
	if e.nonRootRefused() {
		return e.adoptFail("not_root", "恢复需要 root 权限")
	}
	if !e.acquireLock() {
		return ExitErr
	}
	name := markerRef(e.backup("adopt-last"))
	dir := e.backup(name)
	man, err := os.ReadFile(filepath.Join(dir, "MANIFEST.sha256"))
	if name == "" || err != nil {
		return e.adoptFail("no_backup", "未找到接管前备份")
	}
	files := map[string][]byte{}
	for _, l := range strings.Split(strings.TrimSpace(string(man)), "\n") {
		sum, f, ok := strings.Cut(l, "  ")
		b, err := os.ReadFile(filepath.Join(dir, f))
		s := sha256.Sum256(b)
		if !ok || err != nil || hex.EncodeToString(s[:]) != sum {
			return e.adoptFail("backup_corrupt", "接管前备份校验失败，未做任何修改")
		}
		files[f] = b
	}
	if !e.runInit(ctx, e.Env.OpenClashInit, "stop") {
		return e.adoptFail("stop_failed", "停止 OpenClash 失败")
	}
	ok := true
	for _, c := range []string{"openclash", "dhcp"} {
		_, _, code, err := e.Run.Run(ctx, "uci", []string{"import", c}, files["uci-"+c+".txt"])
		ok = ok && err == nil && code == 0
	}
	if p := strings.TrimSpace(string(files["source.path"])); p != "" {
		ok = ok && os.WriteFile(p, files["source.yaml"], 0o644) == nil
	}
	if p := strings.TrimSpace(string(files["overwrite.path"])); p != "" {
		_ = os.Remove(p + ".homenet-disabled")
		ok = ok && os.WriteFile(p, files["overwrite.sh"], 0o755) == nil
	}
	_ = os.Remove(intent.Path(e.etcDir()))
	_ = os.Remove(vault.Path(e.etcDir()))
	_ = os.Remove(filepath.Join(e.etcDir(), "require-window"))
	if !e.runInit(ctx, e.Env.OpenClashInit, "start") || !ok {
		return e.adoptFail("restore_failed", "恢复接管前配置失败")
	}
	// the pre-adoption configuration must actually come up (same settled-health
	// check as a recovery); a core that fails to start is RESTORE_FAILED.
	if !e.restoredHealthy(ctx) {
		e.adoptReason = "restore_unhealthy"
		e.Err("已写回接管前配置，但代理插件未能稳定运行（" + e.RecoveryReason + "），请手动检查")
		return ExitRestoreF
	}
	e.Log("已恢复接管前配置（" + name + "）")
	return ExitOK
}

func (e *Engine) uciGet(ctx context.Context, k string) string {
	out, _, _, _ := e.Run.Run(ctx, "uci", []string{"-q", "get", k}, nil)
	return trimOut(out)
}

// disableDNSServers sets enabled=0 on every openclash dns_servers section
// (staged with the managed keys; one commit, rolled back with them).
func (e *Engine) disableDNSServers(ctx context.Context) bool {
	out, _, code, err := e.Run.Run(ctx, "uci", []string{"-q", "show", "openclash"}, nil)
	if err != nil || code != 0 {
		return false
	}
	for _, l := range strings.Split(string(out), "\n") {
		if sec, ok := strings.CutSuffix(l, "=dns_servers"); ok && !e.uci(ctx, nil, "set", sec+".enabled=0") {
			return false
		}
	}
	return true
}
