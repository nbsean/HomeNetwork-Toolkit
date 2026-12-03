package txn

import (
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/compiler"
)

// attributeFailure (B2): before a failed v4 apply is rolled back, log the
// configured default egress (Proxies members, or 无订阅 for the pure
// self-hosted mode). The live selection and the per-subscription node
// counts were already logged by the v4 probe from the loopback controller
// ("失败归因" lines). Names only; the task / CLI log writers redact every
// line (redact.NewWriter).
// Log lines only: the task result is unchanged.
func (e *Engine) attributeFailure() {
	if e.v4 == nil {
		return
	}
	s := "失败归因 默认出口（配置）: Proxies = " + strings.Join(compiler.DefaultEgress(e.v4.mode.Intent.Doc), ", ")
	if len(e.v4Airports()) == 0 {
		s += "（纯自建，无订阅）"
	}
	e.Warn(s)
}
