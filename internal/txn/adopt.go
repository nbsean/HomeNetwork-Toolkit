// SPDX-License-Identifier: GPL-3.0-or-later

package txn

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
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
	case e.hasMarker("pending") || e.hasMarker("tx-state.json"):
		return e.adoptPending("pending_tx")
	case isFile(intent.Path(e.etcDir())) || isFile(vault.Path(e.etcDir())):
		return e.adoptFail("already_v4", "已存在 v4 意图配置，接管只用于尚未迁移的路由器")
	case e.windowRequired() && !e.WindowConfirmed:
		return e.adoptFail(ReasonWindowRequired, "请先确认维护窗口，未切换配置")
	}
	dir, ok := e.adoptBackup(ctx, req)
	if !ok {
		return e.adoptFail("backup_failed", "接管前备份失败，未做任何修改")
	}
	ref := filepath.Base(dir)
	e.Log("接管前备份: " + ref)
	if code := e.adoptWrite(ad, ref); code != "" {
		if e.hasMarker("pending") {
			return e.adoptPending(code)
		}
		return e.adoptFail(code, "无法登记维护窗口或写入意图，未切换配置")
	}
	hook := ""
	if isFile(filepath.Join(dir, "overwrite.sh")) {
		if ok, err := platform.RegularFileExists(req.Overwrite + ".homenet-disabled"); ok || err != nil || os.Rename(req.Overwrite, req.Overwrite+".homenet-disabled") != nil {
			return e.adoptUndo(req, ref, hook, "hook_failed", ExitErr)
		}
		hook = req.Overwrite
	}
	seeds := map[string]string{}
	for id, name := range ad.Seeds {
		if p := req.CachePaths[name]; p != "" {
			seeds[id] = p
		}
	}
	// Seed only the private precheck directory until promotion. A failed
	// precheck must leave no provider in a later adoption's live slot.
	e.adoptSeeds, e.adoptInput = seeds, &req.Input
	defer func() { e.adoptSeeds, e.adoptInput = nil, nil }()
	if code := e.Sync(ctx); code != ExitOK {
		return e.adoptUndo(req, ref, hook, "sync_failed", ExitErr)
	}
	e.GenerationID = e.GenerationOut
	// Only this signed adoption may consume its own preparatory marker.
	// A pre-existing window requirement was checked before any write.
	confirmed := e.WindowConfirmed
	e.adopting, e.adoptRef, e.WindowConfirmed = true, ref, true
	defer func() { e.adopting, e.adoptRef, e.WindowConfirmed = false, "", confirmed }()
	switch code := e.Apply(ctx); code {
	case ExitErr, ExitRestored:
		return e.adoptUndo(req, ref, hook, "apply_failed", code)
	case ExitOK: // Mandatory switch checks ran before commit.
	default:
		// Never tear down a live pair on failed recovery or a post-commit signal.
		e.adoptReason = "apply_failed"
		return code
	}
	e.Log("接管完成: 已迁移到 v4 意图（备份 " + filepath.Base(dir) + "）")
	return ExitOK
}

// seedAdoptedCaches copies each adopted airport's source provider cache to
// proxy_provider/sub_<id>.yaml (timestamps kept, so the core refetches a
// stale cache at once and keeps a fresh one): the first v4 start has nodes
// without a cold download. Same cache validation as the LKG restore; only paths
// inside the OpenClash directory; a valid v4 cache is never overwritten.
// Best effort: returns the number seeded.
func (e *Engine) seedAdoptedCaches(seeds map[string]string, dir string) int {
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
		dst := filepath.Join(dir, providerFile(id))
		if exists, err := platform.RegularFileExists(dst); exists || err != nil {
			continue
		}
		b, fi, _, why := readSeed(p)
		if why != "" || os.MkdirAll(dir, 0o700) != nil || platform.WritePrivateFile(dst, b) != nil {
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
	dir := e.backup("adopt-" + time.Now().UTC().Format("20060102T150405.000000000Z"))
	if os.Mkdir(dir, 0o700) != nil {
		return "", false
	}
	var man strings.Builder
	put := func(name string, b []byte) bool {
		if platform.WritePrivateFile(filepath.Join(dir, name), b) != nil {
			return false
		}
		man.WriteString(platform.SHA256Hex(b) + "  " + name + "\n")
		return true
	}
	for _, c := range []string{"openclash", "dhcp"} {
		out, _, code, err := e.Run.Run(ctx, "uci", []string{"export", c}, nil)
		if err != nil || code != 0 || !validExport(out, c) || !put("uci-"+c+".txt", out) {
			return dir, false
		}
	}
	src, err := platform.ReadRegularFile(req.SourcePath, 4<<20)
	if err != nil || !bytes.Equal(src, req.Input.Config) || !safeAdoptPath(req.SourcePath) || !put("source.yaml", src) || !put("source.path", []byte(req.SourcePath+"\n")) {
		return dir, false
	}
	if ok, err := platform.RegularFileExists(req.Overwrite); req.Overwrite != "" && (ok || err != nil) {
		b, err := platform.ReadRegularFile(req.Overwrite, 1<<20)
		if err != nil || !safeAdoptPath(req.Overwrite) || !put("overwrite.sh", b) || !put("overwrite.path", []byte(req.Overwrite+"\n")) {
			return dir, false
		}
	}
	if isFile(filepath.Join(e.etcDir(), "require-window")) && !put("keep-window", []byte("1\n")) {
		return dir, false
	}
	return dir, put("MANIFEST.sha256", []byte(man.String())) && writeMarker(e.backup("adopt-last"), filepath.Base(dir)) == nil
}

// adoptWrite stores the credentials then intent.json (revision 1).
func (e *Engine) adoptWrite(ad compiler.Adoption, ref string) string {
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
	if err != nil || !e.pinRestore(ref) {
		return "write_failed"
	}
	// Require a durable gate before exposing either file to another writer.
	window := filepath.Join(dir, "require-window")
	keepWindow := isFile(filepath.Join(e.backup(ref), "keep-window"))
	if !keepWindow && platform.WritePrivateFile(window, []byte("1\n")) != nil {
		e.finishMarkers("")
		return "window_failed"
	}
	if platform.WritePrivatePair(vault.Path(dir), a, intent.Path(dir), b) != nil {
		if !platform.PairPending(dir) && !isFile(intent.Path(dir)) && !isFile(vault.Path(dir)) && (keepWindow || removeMarker(window)) {
			e.finishMarkers("")
		}
		return "write_failed"
	}
	return ""
}

func (e *Engine) adoptPending(reason string) int {
	e.adoptReason = reason
	e.Err("恢复未完成，请核对事务标记和接管备份，重试原恢复操作")
	return ExitRestoreF
}

// Apply already verified the snapshot on ExitRestored. On a preflight
// error no UCI write occurred. Never discard the pair on uncertain undo.
func (e *Engine) adoptUndo(req AdoptReq, ref, hook, reason string, code int) int {
	if !e.pinRestore(ref) {
		return e.adoptPending("pending_tx")
	}
	release, err := intent.Lock(e.etcDir())
	if err != nil {
		return e.adoptPending("undo_failed")
	}
	defer release()
	if hook != "" {
		if ok, err := platform.RegularFileExists(hook); err != nil || ok || os.Rename(hook+".homenet-disabled", hook) != nil {
			return e.adoptPending("undo_failed")
		}
	}
	if code == ExitRestored {
		ctx := context.Background()
		if v, ok := req.Input.UCI["enable_custom_dns"]; ok && e.uciGet(ctx, "openclash.config.enable_custom_dns") != v {
			if !e.uci(ctx, nil, "set", "openclash.config.enable_custom_dns="+v) || !e.uci(ctx, nil, "commit", "openclash") || e.uciGet(ctx, "openclash.config.enable_custom_dns") != v {
				return e.adoptPending("undo_failed")
			}
		}
	}
	if !e.retireAdoption(ref) {
		return e.adoptPending("undo_failed")
	}
	e.adoptReason = reason
	e.Log("已撤销接管写入（备份保留: " + ref + "）")
	return code
}

// Only after verification. The pending reference outlives every removal,
// so an interrupted cleanup can be retried against the exact same backup.
func (e *Engine) retireAdoption(ref string) bool {
	dir := e.etcDir()
	if !removeMarker(intent.Path(dir)) || !removeMarker(vault.Path(dir)) ||
		(!isFile(filepath.Join(e.backup(ref), "keep-window")) && !removeMarker(filepath.Join(dir, "require-window"))) {
		return false
	}
	e.finishMarkers("")
	return e.RollbackIssue == ""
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

func validExport(b []byte, pkg string) bool {
	line, _, _ := bytes.Cut(bytes.TrimSpace(b), []byte("\n"))
	return len(b) <= 1<<20 && string(bytes.TrimSpace(line)) == "package "+pkg
}

func safeAdoptPath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n")
}

// Check the entire closed manifest before stopping OpenClash. A truncated
// but otherwise valid manifest must never silently omit an import or hook.
func (e *Engine) adoptFiles(ref string) map[string][]byte {
	if !strings.HasPrefix(ref, "adopt-") || filepath.Base(ref) != ref {
		return nil
	}
	dir := e.backup(ref)
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		return nil
	}
	man, err := platform.ReadRegularFile(filepath.Join(dir, "MANIFEST.sha256"), 1024)
	if err != nil {
		return nil
	}
	files := map[string][]byte{}
	for _, line := range strings.Split(strings.TrimSpace(string(man)), "\n") {
		sum, f, ok := strings.Cut(line, "  ")
		if _, dup := files[f]; dup || !ok {
			return nil
		}
		max := 1 << 20
		switch f {
		case "source.yaml":
			max = 4 << 20
		case "source.path", "overwrite.path", "keep-window":
			max = 4096
		case "overwrite.sh", "uci-openclash.txt", "uci-dhcp.txt":
		default:
			return nil
		}
		b, err := platform.ReadRegularFile(filepath.Join(dir, f), max)
		if err != nil || platform.SHA256Hex(b) != sum {
			return nil
		}
		files[f] = b
	}
	keep, err := platform.RegularFileExists(filepath.Join(dir, "keep-window"))
	if err != nil || keep != (files["keep-window"] != nil) || keep && string(files["keep-window"]) != "1\n" {
		return nil
	}
	_, script := files["overwrite.sh"]
	_, path := files["overwrite.path"]
	exists, err := platform.RegularFileExists(filepath.Join(dir, "overwrite.sh"))
	if err != nil || script != exists || script != path || len(files["source.yaml"]) == 0 ||
		!validExport(files["uci-openclash.txt"], "openclash") || !validExport(files["uci-dhcp.txt"], "dhcp") {
		return nil
	}
	return files
}

// AdoptRestore retains the managed pair and the disabled hook until the
// pre-adoption files have been written and the restored service is stable.
func (e *Engine) AdoptRestore(ctx context.Context) int {
	if e.nonRootRefused() {
		return e.adoptFail("not_root", "恢复需要 root 权限")
	}
	if !e.acquireLock() {
		return ExitErr
	}
	ref := markerRef(e.backup("adopt-last"))
	if ref == "" {
		return e.adoptFail("no_backup", "未找到接管前备份")
	}
	files := e.adoptFiles(ref)
	src := strings.TrimSuffix(string(files["source.path"]), "\n")
	hook := strings.TrimSuffix(string(files["overwrite.path"]), "\n")
	if !safeAdoptPath(src) || files["overwrite.path"] != nil && (!safeAdoptPath(hook) || hook == src) {
		return e.adoptFail("backup_corrupt", "接管前备份校验失败，未停服")
	}
	dir := e.etcDir()
	if platform.EnsurePrivateDir(dir) != nil {
		return e.adoptFail("write_failed", "配置目录不可用，未停服")
	}
	release, err := intent.Lock(dir)
	if err != nil {
		return e.adoptFail("write_failed", "配置正忙或仍待恢复，未停服")
	}
	defer release()
	paths := []string{src, intent.Path(dir), vault.Path(dir), filepath.Join(dir, "require-window")}
	if hook != "" {
		paths = append(paths, hook, hook+".homenet-disabled")
	}
	for _, p := range paths {
		if _, err := platform.RegularFileExists(p); err != nil {
			return e.adoptFail("write_failed", "恢复目标异常，未停服")
		}
	}
	need := uint64(max(0, e.Env.MinFreeMiB)) << 20
	for _, b := range files {
		need += uint64(len(b))
	}
	for _, p := range []string{dir, filepath.Dir(src), filepath.Dir(hook)} {
		if p == "." {
			continue
		}
		fs, err := platform.Statfs(p)
		if err != nil || fs.AvailableBytes < need+8*fs.BlockSize {
			return e.adoptFail("space_failed", "恢复目录不可用或空间不足，未停服")
		}
	}
	if !e.pinRestore(ref) {
		return e.adoptPending("pending_tx")
	}
	if !e.runInit(ctx, e.Env.OpenClashInit, "stop") {
		return e.adoptPending("stop_failed")
	}
	// Install the files before changing config_path. Stop on the first
	// failed import and still try to restart the service on the prior path.
	ok := platform.WriteFileAtomic(src, files["source.yaml"], 0o600) == nil
	if hook != "" {
		ok = ok && platform.WriteFileAtomic(hook, files["overwrite.sh"], 0o700) == nil
	}
	for _, c := range []string{"openclash", "dhcp"} {
		ok = ok && e.uci(ctx, files["uci-"+c+".txt"], "import", c)
	}
	if !e.runInit(ctx, e.Env.OpenClashInit, "start") || !ok {
		return e.adoptPending("restore_failed")
	}
	if !e.restoredHealthy(ctx) {
		e.Err("接管前配置未能稳定运行（" + e.RecoveryReason + "）")
		return e.adoptPending("restore_unhealthy")
	}
	if hook != "" && !removeMarker(hook+".homenet-disabled") || !e.retireAdoption(ref) {
		return e.adoptPending("undo_failed")
	}
	e.Log("已恢复接管前配置（" + ref + "）")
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
