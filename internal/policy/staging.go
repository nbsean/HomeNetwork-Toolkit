package policy

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Staging generation management: a 1:1 port of staging-publish / verify /
// promote / cleanup and tx-write-state from openclash/secrets-engine.py.

var genIDRe = regexp.MustCompile(`^gen-[A-Za-z0-9._-]+$`)
var sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func nowISOUTC() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000+00:00")
}

// pyJSONEncodeSorted mirrors json.dumps(value, ensure_ascii=False, indent=2,
// sort_keys=True): insertion-independent, two-space indented, LF output.
func pyJSONEncodeSorted(v any) string {
	return encodeJSONValue(v, 0)
}

func encodeJSONValue(v any, indent int) string {
	pad := strings.Repeat(" ", indent)
	childPad := strings.Repeat(" ", indent+2)
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 {
			return "{}"
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = childPad + pyJSONQuote(k) + ": " + encodeJSONValue(x[k], indent+2)
		}
		return "{\n" + strings.Join(parts, ",\n") + "\n" + pad + "}"
	case []any:
		if len(x) == 0 {
			return "[]"
		}
		parts := make([]string, len(x))
		for i, item := range x {
			parts[i] = childPad + encodeJSONValue(item, indent+2)
		}
		return "[\n" + strings.Join(parts, ",\n") + "\n" + pad + "]"
	case string:
		return pyJSONQuote(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case nil:
		return "null"
	default:
		return pyJSONQuote(fmt.Sprint(x))
	}
}

func writeJSONFile(path string, v any) error {
	return AtomicWriteText(path, pyJSONEncodeSorted(v)+"\n", 0o600)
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

func isFileNoLink(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular()
}

func shaOrEmpty(path string) (string, bool) {
	sum, err := SHA256File(path)
	if err != nil {
		return "", false
	}
	return sum, true
}

func cmdStagingPublish(stagingDir, genID, secretsFile, templateFile, targetCfg, landingFile, highRiskFile, ruleSymlink string) Result {
	if !genIDRe.MatchString(genID) {
		return Result{ErrText: fmt.Sprintf("[staging-publish][ERR] 非法 generation ID: %s\n", genID), Code: 1}
	}
	realStaging := mustAbs(stagingDir)
	genRel := "generations/" + genID
	genDir := filepath.Join(realStaging, "generations", genID)
	st, err := os.Lstat(genDir)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return Result{ErrText: fmt.Sprintf("[staging-publish][ERR] 代际目录不存在: %s\n", genDir), Code: 1}
	}
	_ = os.Chmod(genDir, 0o700)

	cfgName := filepath.Base(targetCfg)
	landName := filepath.Base(landingFile)
	hrName := filepath.Base(highRiskFile)
	cfgSrc := filepath.Join(genDir, cfgName)
	landSrc := filepath.Join(genDir, landName)
	hrSrc := filepath.Join(genDir, hrName)

	if msg, ok := validatePublishArtifacts(cfgSrc, landSrc); !ok {
		return Result{ErrText: msg, Code: 1}
	}
	hrSpec, hrErr := buildHighRiskSpec(hrSrc, hrName, highRiskFile, ruleSymlink)
	if hrErr != "" {
		return Result{ErrText: hrErr, Code: 1}
	}

	if !fileIsFile(secretsFile) || !fileIsFile(templateFile) {
		return Result{ErrText: "[staging-publish][ERR] 缺少 secrets.yaml 或主配置模板文件\n", Code: 1}
	}
	secSum, ok1 := shaOrEmpty(secretsFile)
	tplSum, ok2 := shaOrEmpty(templateFile)
	cfgSum, ok3 := shaOrEmpty(cfgSrc)
	landSum, ok4 := shaOrEmpty(landSrc)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return Result{ErrText: "[staging-publish][ERR] 代际产物摘要计算失败\n", Code: 1}
	}

	manifest := map[string]any{
		"schema_version": 1,
		"generation_id":  genID,
		"created_at_utc": nowISOUTC(),
		"inputs": map[string]any{
			"secrets_path":    mustAbs(secretsFile),
			"secrets_sha256":  secSum,
			"template_path":   mustAbs(templateFile),
			"template_sha256": tplSum,
		},
		"artifacts": map[string]any{
			"config": map[string]any{
				"state": "present", "rel_path": cfgName,
				"target_path": mustAbs(targetCfg), "sha256": cfgSum, "size": fileSize(cfgSrc),
			},
			"landing": map[string]any{
				"state": "present", "rel_path": landName,
				"target_path": mustAbs(landingFile), "sha256": landSum, "size": fileSize(landSrc),
			},
			"high_risk": hrSpec,
		},
	}
	if stderr := writePublishPointer(realStaging, genDir, genRel, genID, manifest); stderr != "" {
		return Result{ErrText: stderr, Code: 1}
	}
	cleanupStagingDirs(realStaging, genID)
	return Result{}
}

// validatePublishArtifacts checks the two always-present generation artifacts.
// A non-empty returned string is the exact [staging-publish][ERR] stderr text.
func validatePublishArtifacts(cfgSrc, landSrc string) (string, bool) {
	for _, item := range []struct{ label, p string }{{"主配置", cfgSrc}, {"落地节点", landSrc}} {
		if !isFileNoLink(item.p) || fileSize(item.p) <= 0 {
			return fmt.Sprintf("[staging-publish][ERR] 代际缺失或空%s文件: %s\n", item.label, item.p), false
		}
		raw, err := os.ReadFile(item.p)
		if err != nil {
			return fmt.Sprintf("[staging-publish][ERR] 代际缺失或空%s文件: %s\n", item.label, item.p), false
		}
		if strings.Contains(strings.ToValidUTF8(string(raw), "\uFFFD"), "<INPUT_") {
			return fmt.Sprintf("[staging-publish][ERR] %s仍含 <INPUT_...> 占位符: %s\n", item.label, item.p), false
		}
	}
	return "", true
}

// buildHighRiskSpec returns the manifest high_risk artifact spec; a non-empty
// second return is the exact [staging-publish][ERR] stderr text.
func buildHighRiskSpec(hrSrc, hrName, highRiskFile, ruleSymlink string) (map[string]any, string) {
	if lexists(hrSrc) {
		if !isFileNoLink(hrSrc) || fileSize(hrSrc) <= 0 {
			return nil, fmt.Sprintf("[staging-publish][ERR] 代际高风险规则文件非法或为空: %s\n", hrSrc)
		}
		sum, ok := shaOrEmpty(hrSrc)
		if !ok {
			return nil, fmt.Sprintf("[staging-publish][ERR] 代际高风险规则文件非法或为空: %s\n", hrSrc)
		}
		return map[string]any{
			"state": "present", "rel_path": hrName,
			"target_path": mustAbs(highRiskFile), "rule_symlink": mustAbs(ruleSymlink),
			"sha256": sum, "size": fileSize(hrSrc),
		}, ""
	}
	return map[string]any{
		"state": "absent", "rel_path": hrName,
		"target_path": mustAbs(highRiskFile), "rule_symlink": mustAbs(ruleSymlink),
		"sha256": nil, "size": 0,
	}, ""
}

// writePublishPointer emits manifest.json and active-generation.json; a
// non-empty return is the exact stderr text for a failure.
func writePublishPointer(realStaging, genDir, genRel, genID string, manifest map[string]any) string {
	manifestAbs := filepath.Join(genDir, "manifest.json")
	if err := writeJSONFile(manifestAbs, manifest); err != nil {
		return err.Error() + "\n"
	}
	manifestSHA, ok := shaOrEmpty(manifestAbs)
	if !ok {
		return "[staging-publish][ERR] 代际清单摘要计算失败\n"
	}
	pointer := map[string]any{
		"schema_version":  1,
		"generation_id":   genID,
		"manifest_rel":    genRel + "/manifest.json",
		"manifest_sha256": manifestSHA,
		"updated_at_utc":  nowISOUTC(),
	}
	if err := writeJSONFile(filepath.Join(realStaging, "active-generation.json"), pointer); err != nil {
		return err.Error() + "\n"
	}
	return ""
}

// cleanupStagingDirs removes stale generations and stray staging-root files,
// leaving only the active generation and its pointer.
func cleanupStagingDirs(realStaging, genID string) {
	gensRoot := filepath.Join(realStaging, "generations")
	if entries, err := os.ReadDir(gensRoot); err == nil {
		for _, e := range entries {
			if e.Name() == genID {
				continue
			}
			old := filepath.Join(gensRoot, e.Name())
			if st, err := os.Lstat(old); err == nil && st.IsDir() {
				_ = os.RemoveAll(old)
			}
		}
	}
	if entries, err := os.ReadDir(realStaging); err == nil {
		for _, e := range entries {
			name := e.Name()
			if name == "generations" || name == "active-generation.json" {
				continue
			}
			p := filepath.Join(realStaging, name)
			if st, err := os.Lstat(p); err == nil && (st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0) {
				_ = os.Remove(p)
			}
		}
	}
}

func fileSize(p string) int64 {
	st, err := os.Stat(p)
	if err != nil {
		return 0
	}
	return st.Size()
}

func isWithin(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel)
}

type generationCtx struct {
	manifest map[string]any
	genDir   string
	pointer  map[string]any
}

func loadAndVerifyGeneration(stagingDir, secretsFile, targetCfg, landingFile, highRiskFile, ruleSymlink string) (*generationCtx, error) {
	realStaging, err := filepath.EvalSymlinks(stagingDir)
	if err != nil {
		realStaging = mustAbs(stagingDir)
	}
	ptr, err := loadActiveGenerationPointer(realStaging)
	if err != nil {
		return nil, err
	}
	genID := jsonString(ptr["generation_id"])
	manifest, genDir, err := loadVerifiedManifest(realStaging, ptr, genID)
	if err != nil {
		return nil, err
	}
	if err := verifyGenerationSecrets(manifest, secretsFile); err != nil {
		return nil, err
	}
	if err := verifyGenerationArtifacts(manifest, genDir, targetCfg, landingFile, highRiskFile, ruleSymlink); err != nil {
		return nil, err
	}
	return &generationCtx{manifest: manifest, genDir: genDir, pointer: ptr}, nil
}

func loadActiveGenerationPointer(realStaging string) (map[string]any, error) {
	ptrPath := filepath.Join(realStaging, "active-generation.json")
	if !isFileNoLink(ptrPath) {
		return nil, &ValidationError{Msg: fmt.Sprintf("未找到有效 staging 代际登记文件 (%s)，请先执行 ./homenet sync", ptrPath)}
	}
	ptr, perr := readJSONObject(ptrPath)
	if perr != nil {
		return nil, &ValidationError{Msg: "active-generation.json 解析失败: " + perr.Error()}
	}
	genID := jsonString(ptr["generation_id"])
	manifestRel := jsonString(ptr["manifest_rel"])
	expMSHA := strings.ToLower(jsonString(ptr["manifest_sha256"]))
	if !genIDRe.MatchString(genID) ||
		manifestRel != "generations/"+genID+"/manifest.json" ||
		!sha256HexRe.MatchString(expMSHA) {
		return nil, &ValidationError{Msg: "active-generation.json 代际元数据非法"}
	}
	return ptr, nil
}

func loadVerifiedManifest(realStaging string, ptr map[string]any, genID string) (map[string]any, string, error) {
	manifestRel := jsonString(ptr["manifest_rel"])
	expMSHA := strings.ToLower(jsonString(ptr["manifest_sha256"]))
	manifestAbs, err := filepath.EvalSymlinks(filepath.Join(realStaging, manifestRel))
	if err != nil || !isWithin(realStaging, manifestAbs) || !isFileNoLink(manifestAbs) {
		return nil, "", &ValidationError{Msg: "代际清单不存在或越界: " + manifestRel}
	}
	if actual, ok := shaOrEmpty(manifestAbs); !ok || actual != expMSHA {
		return nil, "", &ValidationError{Msg: fmt.Sprintf("代际清单 SHA256 校验失败（generation=%s）", genID)}
	}
	manifest, merr := readJSONObject(manifestAbs)
	if merr != nil {
		return nil, "", &ValidationError{Msg: "代际清单解析失败: " + merr.Error()}
	}
	if jsonInt(manifest["schema_version"]) != 1 || jsonString(manifest["generation_id"]) != genID {
		return nil, "", &ValidationError{Msg: fmt.Sprintf("代际清单 generation_id 不匹配: %s != %s", jsonString(manifest["generation_id"]), genID)}
	}
	return manifest, filepath.Dir(manifestAbs), nil
}

func verifyGenerationSecrets(manifest map[string]any, secretsFile string) error {
	inputs, _ := manifest["inputs"].(map[string]any)
	if inputs == nil {
		inputs = map[string]any{}
	}
	if !fileIsFile(secretsFile) {
		return &ValidationError{Msg: "缺少凭据文件: " + secretsFile}
	}
	if actual, ok := shaOrEmpty(secretsFile); !ok || actual != strings.ToLower(jsonString(inputs["secrets_sha256"])) {
		return &ValidationError{Msg: "DIGEST_MISMATCH: secrets.yaml 在 sync 后发生变化，请重新执行 ./homenet sync"}
	}
	return nil
}

func verifyGenerationArtifacts(manifest map[string]any, genDir, targetCfg, landingFile, highRiskFile, ruleSymlink string) error {
	artifacts, _ := manifest["artifacts"].(map[string]any)
	if artifacts == nil {
		artifacts = map[string]any{}
	}
	expected := map[string]string{
		"config":    mustAbs(targetCfg),
		"landing":   mustAbs(landingFile),
		"high_risk": mustAbs(highRiskFile),
	}
	declared := map[string]bool{"manifest.json": true}
	for _, key := range []string{"config", "landing", "high_risk"} {
		if err := verifyOneArtifact(key, artifacts[key], genDir, expected[key], declared); err != nil {
			return err
		}
	}
	hrSpec, _ := artifacts["high_risk"].(map[string]any)
	if hrSpec != nil {
		if link := jsonString(hrSpec["rule_symlink"]); link != "" && mustAbs(link) != mustAbs(ruleSymlink) {
			return &ValidationError{Msg: "代际高风险规则软链路径不匹配"}
		}
	}
	if entries, err := os.ReadDir(genDir); err == nil {
		var extra []string
		for _, e := range entries {
			if !declared[e.Name()] {
				extra = append(extra, e.Name())
			}
		}
		if len(extra) > 0 {
			sort.Strings(extra)
			return &ValidationError{Msg: "代际目录包含未登记的异常文件: " + pyListRepr(extra)}
		}
	}
	return nil
}

func verifyOneArtifact(key string, rawSpec any, genDir, expectedPath string, declared map[string]bool) error {
	spec, ok := rawSpec.(map[string]any)
	if !ok {
		return &ValidationError{Msg: "代际清单缺少产物声明: " + key}
	}
	if mustAbs(jsonString(spec["target_path"])) != expectedPath {
		return &ValidationError{Msg: fmt.Sprintf("代际目标路径不匹配 (%s): %s != %s", key, jsonString(spec["target_path"]), expectedPath)}
	}
	relP := jsonString(spec["rel_path"])
	if relP == "" || strings.ContainsAny(relP, "/\\") || relP == "." || relP == ".." {
		return &ValidationError{Msg: fmt.Sprintf("代际产物相对路径非法 (%s): %s", key, relP)}
	}
	artAbs := filepath.Join(genDir, relP)
	state := jsonString(spec["state"])
	if (key == "config" || key == "landing") && state != "present" {
		return &ValidationError{Msg: fmt.Sprintf("代际产物 %s 必须存在", key)}
	}
	switch state {
	case "present":
		if !isFileNoLink(artAbs) || fileSize(artAbs) <= 0 {
			return &ValidationError{Msg: fmt.Sprintf("代际产物缺失或为空 (%s): %s", key, artAbs)}
		}
		if actual, ok := shaOrEmpty(artAbs); !ok || actual != strings.ToLower(jsonString(spec["sha256"])) {
			return &ValidationError{Msg: fmt.Sprintf("代际产物摘要不匹配 (%s): %s", key, artAbs)}
		}
		raw, _ := os.ReadFile(artAbs)
		if strings.Contains(strings.ToValidUTF8(string(raw), "\uFFFD"), "<INPUT_") {
			return &ValidationError{Msg: fmt.Sprintf("代际产物含未替换占位符 (%s): %s", key, artAbs)}
		}
		declared[relP] = true
	case "absent":
		if lexists(artAbs) {
			return &ValidationError{Msg: fmt.Sprintf("代际声明应缺失的文件却存在残留 (%s): %s", key, artAbs)}
		}
	default:
		return &ValidationError{Msg: fmt.Sprintf("代际产物状态非法 (%s): %s", key, state)}
	}
	return nil
}

func pyListRepr(items []string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = "'" + s + "'"
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func readJSONObject(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func jsonString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	}
	return ""
}

func jsonInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	}
	return 0
}

func cmdStagingVerify(stagingDir, secretsFile, targetCfg, landingFile, highRiskFile, ruleSymlink string) Result {
	ctx, err := loadAndVerifyGeneration(stagingDir, secretsFile, targetCfg, landingFile, highRiskFile, ruleSymlink)
	if err != nil {
		return Result{ErrText: "[staging-verify][ERR] " + err.Error() + "\n", Code: 1}
	}
	arts, _ := ctx.manifest["artifacts"].(map[string]any)
	cfgSpec, _ := arts["config"].(map[string]any)
	landSpec, _ := arts["landing"].(map[string]any)
	hrSpec, _ := arts["high_risk"].(map[string]any)
	hrState := jsonString(hrSpec["state"])
	hrPath := ""
	if hrState == "present" {
		hrPath = filepath.Join(ctx.genDir, jsonString(hrSpec["rel_path"]))
	}
	out := "{" + pyJSONQuote("generation_id") + ": " + pyJSONQuote(jsonString(ctx.manifest["generation_id"])) +
		", " + pyJSONQuote("gen_dir") + ": " + pyJSONQuote(ctx.genDir) +
		", " + pyJSONQuote("config_path") + ": " + pyJSONQuote(filepath.Join(ctx.genDir, jsonString(cfgSpec["rel_path"]))) +
		", " + pyJSONQuote("landing_path") + ": " + pyJSONQuote(filepath.Join(ctx.genDir, jsonString(landSpec["rel_path"]))) +
		", " + pyJSONQuote("high_risk_state") + ": " + pyJSONQuote(hrState) +
		", " + pyJSONQuote("high_risk_path") + ": " + pyJSONQuote(hrPath) + "}\n"
	return Result{OutText: out}
}

func copyTo(dst *os.File, src *os.File) (int64, error) {
	buf := make([]byte, 65536)
	var total int64
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := fsWrite(dst, buf[:n]); werr != nil {
				return total, werr
			}
			total += int64(n)
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

func atomicSymlink(target, linkPath string) error {
	if err := ensureParent(linkPath); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d.%s", linkPath, os.Getpid(), randHex(4))
	if lexists(tmp) {
		_ = fsRemove(tmp)
	}
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := fsRename(tmp, linkPath); err != nil {
		_ = fsRemove(tmp)
		return err
	}
	return nil
}

func atomicRestoreFromBackup(bakPath, dstPath string, mode os.FileMode, tag string) error {
	if bakPath == "" || !isFileNoLink(bakPath) {
		return fmt.Errorf("缺少恢复副本 %s", bakPath)
	}
	tmp := fmt.Sprintf("%s.%s.%d.%s", dstPath, tag, os.Getpid(), randHex(4))
	src, err := fsOpen(bakPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := fsOpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := copyTo(dst, src); err != nil {
		dst.Close()
		_ = fsRemove(tmp)
		return err
	}
	dst.Sync()
	dst.Close()
	if err := fsChmod(tmp, mode); err != nil { // D-e
		_ = fsRemove(tmp)
		return err
	}
	if err := fsRename(tmp, dstPath); err != nil {
		_ = fsRemove(tmp)
		return err
	}
	return nil
}

func cmdStagingCleanup(stagingDir, genID string) Result {
	if !genIDRe.MatchString(genID) {
		return Result{ErrText: fmt.Sprintf("[staging-cleanup][ERR] 非法 generation ID: %s\n", genID), Code: 1}
	}
	realStaging := mustAbs(stagingDir)
	ptrPath := filepath.Join(realStaging, "active-generation.json")
	if isFileNoLink(ptrPath) {
		if ptr, err := readJSONObject(ptrPath); err == nil && jsonString(ptr["generation_id"]) == genID {
			_ = os.Remove(ptrPath)
		}
	}
	genDir := filepath.Join(realStaging, "generations", genID)
	if st, err := os.Lstat(genDir); err == nil && st.IsDir() && st.Mode()&os.ModeSymlink == 0 {
		_ = os.RemoveAll(genDir)
	}
	return Result{}
}

func cmdTxWriteState(statePath, snapshotBase, generationID, phase, note string) Result {
	data := map[string]any{
		"schema_version": 1,
		"snapshot":       snapshotBase,
		"generation_id":  generationID,
		"phase":          phase,
		"note":           note,
		"updated_at_utc": nowISOUTC(),
	}
	if err := writeJSONFile(statePath, data); err != nil {
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	return Result{}
}
