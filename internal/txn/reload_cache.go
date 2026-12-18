// SPDX-License-Identifier: GPL-3.0-or-later
package txn

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/policy"
)

// Keep a bounded, private copy only during a hot transaction. Restore to
// the previous generation only. Never transplant one source into another.
type ruleBackup struct {
	dir   string
	files []string
	state cacheSummary
}

const ruleBackupLimit = 4 << 20

// One bounded summary per reverted reload. Never retain the filename,
// controller data or the underlying filesystem errors in the task.
type cacheSummary struct {
	missing, empty                             int
	limited                                    int
	noSpace, noLink, changed, failed, pressure bool
}

func (s *cacheSummary) record(r platform.CacheResult) {
	switch r {
	case platform.CacheKept:
		return
	case platform.CacheFilledMissing:
		s.missing++
	case platform.CacheFilledEmpty:
		s.empty++
	case platform.CacheNoSpace:
		s.noSpace = true
	case platform.CacheNoLink:
		s.noLink = true
	case platform.CacheChanged:
		s.changed = true
	default:
		s.failed = true
	}
}

func (s cacheSummary) report(e *Engine, protected int) {
	if s.limited > 0 {
		e.sourceWarning("规则缓存已保护 " + strconv.Itoa(protected) + " 份，另有 " + strconv.Itoa(s.limited) + " 份超出 4 MiB 额度")
	}
	if s.missing+s.empty > 0 {
		e.Warn("[provider] 规则缓存已补回（缺失 " + strconv.Itoa(s.missing) + "，空文件 " + strconv.Itoa(s.empty) + "），等待内核复验")
	}
	var why []string
	if s.pressure {
		why = append(why, "内存保护")
	}
	if s.noSpace {
		why = append(why, "存储空间不足")
	}
	if s.noLink {
		why = append(why, "无法创建硬链接")
	}
	if s.changed {
		why = append(why, "目标已变化")
	}
	if s.failed {
		why = append(why, "读写或校验失败")
	}
	if len(why) != 0 {
		e.sourceWarning("规则缓存补回未确认（" + strings.Join(why, "、") + "）")
	}
}

func (e *Engine) protectRules(ctx context.Context, h *hotState) (b ruleBackup) {
	if e.Env.RuleDir == "" {
		return
	}
	if readPressure() != nil {
		b.state.pressure = true
		return
	}
	st, err := os.Lstat(e.Env.RuleDir)
	if err != nil || !st.IsDir() {
		return
	}
	old, err := compiler.Applied(e.v4Staging())
	if err != nil {
		return
	}
	raw, err := platform.ReadRegularFile(e.v4.target, maxSeedBytes)
	if err != nil || policy.SHA256Bytes(raw) != old.ConfigSHA256 {
		return
	}
	if !rulesLoaded(ruleNames(raw), e.ctlBody(ctx, h.running, "/providers/rules")) {
		return
	}
	b.dir, err = e.newTempDir("homenet-rules.", nil)
	if err != nil {
		b.state.record(platform.CacheWriteError(err))
		return
	}
	left := ruleBackupLimit
	seen := make(map[string]bool)
	for _, p := range providerPath.FindAllSubmatch(raw, -1) {
		file, ok := strings.CutPrefix(string(p[1]), "rule_provider/")
		if !ok || filepath.Base(file) != file || (compiler.ManagedRuleURL(file) == "" && !pinnedCache.MatchString(file) && !strings.HasPrefix(file, "u-")) {
			continue
		}
		if seen[file] {
			continue
		}
		seen[file] = true
		if readPressure() != nil {
			b.state.pressure = true
			break
		}
		if ctx.Err() != nil {
			break
		}
		left -= b.protectFile(e.Env.RuleDir, file, left)
	}
	return
}

func (b *ruleBackup) protectFile(dir, file string, left int) int {
	n, err := platform.BackupRuleCache(filepath.Join(dir, file), filepath.Join(b.dir, file), left)
	if err == platform.ErrCacheBudget {
		b.state.limited++
	} else if err != nil && err != os.ErrInvalid && !os.IsExist(err) {
		b.state.record(platform.CacheWriteError(err))
	}
	if n > 0 {
		b.files = append(b.files, file)
	}
	return n
}

func (e *Engine) recoverRules(b ruleBackup) {
	for _, file := range b.files {
		if readPressure() != nil {
			b.state.pressure = true
			break
		}
		target := filepath.Join(e.Env.RuleDir, file)
		b.state.record(platform.RestoreRuleCache(filepath.Join(b.dir, file), target, ruleBackupLimit))
	}
	b.state.report(e, len(b.files))
}

// Only inspect new core messages from this operation. Never copy log
// lines, provider IDs, credentials, node names or URLs into task output.
func (e *Engine) sourceWarnings(before os.FileInfo) {
	if before == nil || !before.Mode().IsRegular() {
		return
	}
	f, err := os.Open("/tmp/openclash.log")
	if err != nil {
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(before, st) || st.Size() <= before.Size() {
		return
	}
	offset := max(before.Size(), st.Size()-(64<<10))
	data := make([]byte, st.Size()-offset)
	if _, err = f.ReadAt(data, offset); err != nil {
		return
	}
	e.sourceMessages(data)
}

func (e *Engine) sourceMessages(data []byte) {
	lines := bytes.Split(data, []byte("\n"))
	for _, line := range lines {
		_, part, ok := bytes.Cut(line, []byte("[Provider] "))
		if !ok {
			continue
		}
		id, _, ok := bytes.Cut(part, []byte(" pull error"))
		if !ok || len(id) > 80 {
			continue
		}
		name := string(id)
		if strings.HasPrefix(name, "u-") || compiler.ManagedRuleURL(name+".txt") != "" || compiler.ManagedRuleURL(name+".mrs") != "" {
			e.ruleWarning(name, " 更新失败")
		}
	}
	for i, item := range e.v4Airports() {
		m, _ := item.(map[string]any)
		id, _ := m["id"].(string)
		if id == "" {
			continue
		}
		marker := []byte("[Provider] sub_" + id + " pull error")
		for _, line := range lines {
			if !bytes.Contains(line, marker) {
				continue
			}
			msg := "订阅 " + strconv.Itoa(i+1) + " 更新失败"
			if bytes.Contains(line, []byte("404 Not Found")) {
				msg += "（HTTP 404）"
			}
			e.sourceWarning(msg)
			break
		}
	}
}

func (e *Engine) sourceWarning(msg string) {
	if msg == "" || strings.Contains(e.SourceIssue, msg) || len(e.SourceIssue) > 180 {
		return
	}
	if e.SourceIssue != "" {
		e.SourceIssue += "、"
	}
	e.SourceIssue += msg
	e.Warn("[provider] " + msg)
}
