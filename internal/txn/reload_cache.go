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
}

func (e *Engine) protectRules(ctx context.Context, h *hotState) (b ruleBackup) {
	if readPressure() != nil || e.Env.RuleDir == "" {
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
		return
	}
	left := 4 << 20
	for _, p := range providerPath.FindAllSubmatch(raw, -1) {
		file, ok := strings.CutPrefix(string(p[1]), "rule_provider/")
		if !ok || filepath.Base(file) != file || (compiler.ManagedRuleURL(file) == "" && !pinnedCache.MatchString(file) && !strings.HasPrefix(file, "u-")) {
			continue
		}
		if readPressure() != nil || ctx.Err() != nil {
			break
		}
		n := platform.CopyRuleCache(filepath.Join(e.Env.RuleDir, file), filepath.Join(b.dir, file), left)
		if n > 0 {
			left -= n
			b.files = append(b.files, file)
		}
	}
	return
}

func (e *Engine) recoverRules(b ruleBackup) {
	for _, file := range b.files {
		target := filepath.Join(e.Env.RuleDir, file)
		st, err := os.Lstat(target)
		// Mihomo owns any non-empty update. Never roll back a newer live
		// cache or replace links. Revalidation after PUT remains mandatory.
		if !os.IsNotExist(err) && (err != nil || !st.Mode().IsRegular() || st.Size() != 0) {
			continue
		}
		if readPressure() != nil {
			return
		}
		data := platform.ReadInspectionCache(filepath.Join(b.dir, file), 4<<20)
		if len(data) > 0 && platform.WritePrivateFile(target, data) == nil {
			e.Warn("[provider] 已找回上一配置的规则缓存，等待内核复验")
		}
	}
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
