package policy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

const maxFetchBytes = 5 * 1024 * 1024

// cmdSafeFetch ports cmd_safe_fetch: strict pre/post URL whitelist, PAT only
// in a curl stdin config (-K -), 5 MiB hard limit and 0600 output.
func cmdSafeFetch(secretsPath, url, outPath string) Result {
	if ok, reason := ValidateGitHubURL(url); !ok {
		return Result{ErrText: "[secrets-engine][ERR] 拒绝拉取不安全 URL: " + reason + "\n", Code: 1}
	}
	data, err := ParseSecretsYAML(secretsPath)
	if err != nil {
		return Result{ErrText: "[secrets-engine][ERR] secrets.yaml 解析失败: " + err.Error() + "\n", Code: 1}
	}
	token := pyStrip(data.GistToken)
	headerLines := []string{
		"header = " + curlQuote("User-Agent: HomeNetwork-Toolkit/0.3.1"),
		"header = " + curlQuote("Accept: application/vnd.github.raw"),
	}
	if token != "" && !IsPlaceholder(token) {
		if strings.ContainsAny(token, "\r\n") {
			return Result{ErrText: "[secrets-engine][ERR] PAT 包含非法换行字符\n", Code: 1}
		}
		headerLines = append(headerLines, "header = "+curlQuote("Authorization: Bearer "+token))
	}
	cfg := "url = " + curlQuote(url) + "\n" + strings.Join(headerLines, "\n") + "\n"

	if err := ensureParent(outPath); err != nil {
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	dir := filepath.Dir(mustAbs(outPath))
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.dl.%d.%s", filepath.Base(outPath), os.Getpid(), randHex(4)))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	f.Close()

	res, ferr := platform.FetchURLToFile(cfg, tmp)
	if ferr != nil {
		tooLarge := errors.Is(ferr, platform.ErrFetchTooLarge) || fileSize(tmp) > maxFetchBytes
		_ = os.Remove(tmp)
		if tooLarge {
			return Result{ErrText: "[secrets-engine][ERR] 规则文件超过 5 MiB 安全上限\n", Code: 1}
		}
		return Result{ErrText: "[secrets-engine][ERR] 拉取失败: " + classifyFetchError(ferr) + "\n", Code: 1}
	}
	if res.HTTPCode >= 400 {
		_ = os.Remove(tmp)
		return Result{ErrText: fmt.Sprintf("[secrets-engine][ERR] 远端返回 HTTP %d\n", res.HTTPCode), Code: 1}
	}
	if ok, reason := ValidateGitHubURL(res.FinalURL); !ok {
		_ = os.Remove(tmp)
		return Result{ErrText: "[secrets-engine][ERR] 最终响应地址未通过白名单校验: " + reason + "\n", Code: 1}
	}
	if fileSize(tmp) > maxFetchBytes {
		_ = os.Remove(tmp)
		return Result{ErrText: "[secrets-engine][ERR] 规则文件超过 5 MiB 安全上限\n", Code: 1}
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	if err := os.Rename(tmp, outPath); err != nil {
		_ = os.Remove(tmp)
		return Result{ErrText: err.Error() + "\n", Code: 1}
	}
	return Result{}
}

func classifyFetchError(err error) string {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timed out") || strings.Contains(msg, "timeout"):
		return "TimeoutError"
	default:
		return "URLError"
	}
}

// curlQuote renders a curl config value (quoted string) safely.
func curlQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}
