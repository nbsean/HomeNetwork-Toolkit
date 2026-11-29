package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// staging-promote: atomically publish the verified generation artifacts into
// their live paths with a reverse-order undo journal (1:1 port of
// staging_promote in openclash/secrets-engine.py).

var promoteLandingNameRe = regexp.MustCompile(`(?m)^  - name:`)

type promoteOp struct{ src, dst string }

type promoteUndo struct {
	kind string
	val  string
}

type promoteStaged struct {
	tmp, dst string
	undo     promoteUndo
}

type promoteApplied struct {
	dst  string
	undo promoteUndo
}

// promoteTxn carries the journal shared by staging, apply, rollback and the
// final cleanup of .txnext/.txbak files.
type promoteTxn struct {
	stagedTmps    []promoteStaged
	createdTxnext []string
	createdTxbak  []string
	completedUndo map[string]bool
	applied       []promoteApplied
	preserveUndo  bool
}

func cmdStagingPromote(stagingDir, secretsFile, targetCfg, landingFile, highRiskFile, ruleSymlink string) Result {
	ctx, err := loadAndVerifyGeneration(stagingDir, secretsFile, targetCfg, landingFile, highRiskFile, ruleSymlink)
	if err != nil {
		return Result{ErrText: "[staging-promote][ERR] 发布前代际核验失败: " + err.Error() + "\n", Code: 1}
	}
	arts, _ := ctx.manifest["artifacts"].(map[string]any)
	hrSpec, _ := arts["high_risk"].(map[string]any)
	hrPresent := jsonString(hrSpec["state"]) == "present"

	ops, stdout := planPromoteOps(ctx, targetCfg, landingFile, highRiskFile)
	tx := &promoteTxn{completedUndo: map[string]bool{}}
	promoteErr := tx.run(ops, hrPresent, targetCfg, landingFile, highRiskFile, ruleSymlink)
	res := tx.result(promoteErr, stdout)
	tx.cleanup()
	return res
}

// planPromoteOps lists (src, dst) copies in publish order: high-risk rules,
// landing nodes (unless the live cache must be preserved), main config.
func planPromoteOps(ctx *generationCtx, targetCfg, landingFile, highRiskFile string) ([]promoteOp, string) {
	arts, _ := ctx.manifest["artifacts"].(map[string]any)
	cfgSpec, _ := arts["config"].(map[string]any)
	landSpec, _ := arts["landing"].(map[string]any)
	hrSpec, _ := arts["high_risk"].(map[string]any)
	var ops []promoteOp
	if jsonString(hrSpec["state"]) == "present" {
		ops = append(ops, promoteOp{filepath.Join(ctx.genDir, jsonString(hrSpec["rel_path"])), mustAbs(highRiskFile)})
	}
	landingSrc := filepath.Join(ctx.genDir, jsonString(landSpec["rel_path"]))
	landingDst := mustAbs(landingFile)
	preserveLanding := false
	if raw, err := os.ReadFile(landingSrc); err == nil {
		hasName := promoteLandingNameRe.Match(raw)
		if !hasName && isFileNoLink(landingDst) && fileSize(landingDst) > 0 {
			preserveLanding = true
		}
	}
	stdout := ""
	if preserveLanding {
		stdout = fmt.Sprintf("[staging-promote] 暂存 landing_nodes.yaml 无本地节点条目（如 gist_landing_url 模式），保留现有现网缓存: %s\n", landingDst)
	} else {
		ops = append(ops, promoteOp{landingSrc, landingDst})
	}
	ops = append(ops, promoteOp{filepath.Join(ctx.genDir, jsonString(cfgSpec["rel_path"])), mustAbs(targetCfg)})
	return ops, stdout
}

// captureLive snapshots the current live dst as an undo record.
func (tx *promoteTxn) captureLive(dst string) (promoteUndo, error) {
	if st, err := os.Lstat(dst); err == nil && st.Mode()&os.ModeSymlink != 0 {
		target, _ := os.Readlink(dst)
		return promoteUndo{"symlink", target}, nil
	}
	if !isFileNoLink(dst) {
		return promoteUndo{"absent", ""}, nil
	}
	bak := fmt.Sprintf("%s.txbak.%d.%s", dst, os.Getpid(), randHex(4))
	f, err := fsOpenFile(bak, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return promoteUndo{}, err
	}
	tx.createdTxbak = append(tx.createdTxbak, bak)
	if err := copyFileInto(f, dst); err != nil {
		return promoteUndo{}, err
	}
	if err := fsChmod(bak, 0o600); err != nil { // D-c
		return promoteUndo{}, err
	}
	tx.completedUndo[bak] = true
	return promoteUndo{"file", bak}, nil
}

// copyFileInto copies srcPath into the open f, then fsyncs and closes f.
// A copy or fsync failure closes f and is returned (D-b: the caller's
// transaction then rolls back and cleans up the temp file).
func copyFileInto(f *os.File, srcPath string) error {
	src, err := fsOpen(srcPath)
	if err != nil {
		f.Close()
		return err
	}
	_, cerr := copyTo(f, src)
	src.Close()
	if cerr != nil {
		f.Close()
		return cerr
	}
	if err := fsSync(f); err != nil { // D-b
		f.Close()
		return err
	}
	f.Close()
	return nil
}

// stageOne copies o.src next to o.dst as .txnext and captures the live undo.
func (tx *promoteTxn) stageOne(o promoteOp) error {
	if err := os.MkdirAll(filepath.Dir(o.dst), 0o755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.txnext.%d.%s", o.dst, os.Getpid(), randHex(4))
	f, err := fsOpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	tx.createdTxnext = append(tx.createdTxnext, tmp)
	if err := copyFileInto(f, o.src); err != nil {
		return err
	}
	undo, err := tx.captureLive(o.dst)
	if err != nil {
		return err
	}
	tx.stagedTmps = append(tx.stagedTmps, promoteStaged{tmp, o.dst, undo})
	return nil
}

func (tx *promoteTxn) run(ops []promoteOp, hrPresent bool, targetCfg, landingFile, highRiskFile, ruleSymlink string) error {
	secDir := filepath.Dir(mustAbs(landingFile))
	ruleDir := filepath.Dir(mustAbs(ruleSymlink))
	cfgDir := filepath.Dir(mustAbs(targetCfg))
	for _, d := range []string{secDir, ruleDir, cfgDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	if err := fsChmod(secDir, 0o700); err != nil { // D-d
		return err
	}
	for _, o := range ops {
		if err := tx.stageOne(o); err != nil {
			return err
		}
	}
	symBak := promoteUndo{}
	hasSymBak := false
	if hrPresent {
		var err error
		symBak, err = tx.captureLive(mustAbs(ruleSymlink))
		if err != nil {
			return err
		}
		hasSymBak = true
	}
	for _, stg := range tx.stagedTmps {
		if err := fsChmod(stg.tmp, 0o600); err != nil { // D-a
			return err
		}
		if err := fsRename(stg.tmp, stg.dst); err != nil {
			return err
		}
		tx.applied = append(tx.applied, promoteApplied{stg.dst, stg.undo})
	}
	if !hrPresent {
		return nil
	}
	relLink, err := filepath.Rel(ruleDir, mustAbs(highRiskFile))
	if err != nil {
		return err
	}
	relLink = strings.ReplaceAll(relLink, string(os.PathSeparator), "/")
	if err := atomicSymlink(relLink, mustAbs(ruleSymlink)); err != nil {
		return err
	}
	if hasSymBak {
		tx.applied = append(tx.applied, promoteApplied{mustAbs(ruleSymlink), symBak})
	}
	return nil
}

// rollback replays the undo journal in reverse order.
func (tx *promoteTxn) rollback() (bool, []string) {
	var errs []string
	for i := len(tx.applied) - 1; i >= 0; i-- {
		a := tx.applied[i]
		var rerr error
		switch a.undo.kind {
		case "file":
			rerr = atomicRestoreFromBackup(a.undo.val, a.dst, 0o600, "txbak.rb")
		case "symlink":
			rerr = atomicSymlink(a.undo.val, a.dst)
		case "absent":
			if lexists(a.dst) {
				rerr = fsRemove(a.dst)
			}
		}
		if rerr != nil {
			errs = append(errs, a.dst+": "+rerr.Error())
		}
	}
	return len(errs) == 0, errs
}

func (tx *promoteTxn) result(promoteErr error, stdout string) Result {
	if promoteErr == nil {
		return Result{OutText: stdout}
	}
	rbOK, rbErrs := tx.rollback()
	if !rbOK {
		tx.preserveUndo = true
		return Result{
			OutText: stdout,
			ErrText: fmt.Sprintf("[staging-promote][ERR] ROLLBACK_FAILED: 原子发布失败(%s)且回滚副本失败(%s)，已保留 .txbak.* 副本供人工介入！\n", promoteErr.Error(), strings.Join(rbErrs, "; ")),
			Code:    1,
		}
	}
	return Result{
		OutText: stdout,
		ErrText: fmt.Sprintf("[staging-promote][ERR] 原子发布代际产物失败（已回退已替换文件）: %s\n", promoteErr.Error()),
		Code:    1,
	}
}

// cleanup removes leftover .txnext files and, unless a failed rollback must
// preserve them, every .txbak copy.
func (tx *promoteTxn) cleanup() {
	cleanup := append([]string{}, tx.createdTxnext...)
	for _, stg := range tx.stagedTmps {
		cleanup = append(cleanup, stg.tmp)
	}
	for _, p := range cleanup {
		if lexists(p) {
			_ = fsRemove(p)
		}
	}
	for _, p := range tx.createdTxbak {
		if tx.preserveUndo && tx.completedUndo[p] {
			continue
		}
		if lexists(p) {
			_ = fsRemove(p)
		}
	}
}
