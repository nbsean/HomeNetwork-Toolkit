package surface

import (
	"context"
	"os"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
)

const menuText = "\n============================================\n" +
	"  HomeNetwork-Toolkit 声明式运维入口 (homenet)\n" +
	"============================================\n" +
	"1) init     初始化 sec_providers(700) 与增量补全 secrets.yaml\n" +
	"2) sync     拉取私有规则 -> 渲染配置 -> 内核 -t 预检\n" +
	"3) apply    /root/ 备份 -> 清缓存 -> 切配置并自动探活回滚\n" +
	"4) doctor   一键只读体检（内存/OOM/防火墙/DNS/节点/规则集）\n" +
	"5) rollback 恢复最近快照并重载网络与 OpenClash\n" +
	"6) export   导出真·单文件可移植 OpenClash YAML（零本地 file provider）\n" +
	"7) backup   备份列表 / 校验 / 清理（backup-manager.sh）\n" +
	"8) audit    跨节点安全基线只读审计（security-audit.sh）\n" +
	"9) diag     底层网络与双栈防泄漏诊断\n" +
	"0) 退出\n"

// menuChoices maps a menu answer to the subcommand argv (homenet:3221-3229).
var menuChoices = map[string][]string{
	"1": {"init"}, "2": {"sync"}, "3": {"apply"}, "4": {"doctor"}, "5": {"rollback"},
	"6": {"export"}, "7": {"backup", "list"}, "8": {"audit"}, "9": {"diag"},
}

// menuSelf is the image re-executed for a menu item (bash "$0"); a package
// variable only so tests can point it at the test binary.
var menuSelf = os.Executable

// cmdMenu ports run_menu (homenet:3202-3237): each item runs in a child
// process (this binary + global flags), which inherits stdin; lineReader
// reads byte by byte so the child sees exactly the unread input. EOF or 0
// exits with the last non-zero item code.
func cmdMenu(c *cli, _ []string) int {
	last := 0
	for {
		c.stdout(menuText)
		c.prompt("请选择 [0-9]: ")
		ch, ok := c.stdin.readLine()
		if !ok || ch == "0" {
			return last
		}
		rc := 0
		if argv, known := menuChoices[ch]; known {
			rc = runMenuCmd(c, argv)
		} else {
			c.stdout("无效选项，请输入 0-9\n")
			rc = 1
		}
		if rc != 0 {
			last = rc
		}
	}
}

// runMenuCmd ports run_menu_cmd: `"$0" [--dry-run] [--non-interactive] cmd`,
// stdio inherited; failure warns with the child's exit code.
func runMenuCmd(c *cli, argv []string) int {
	var flags []string
	if c.flags.dryRun {
		flags = append(flags, "--dry-run")
	}
	if c.flags.nonInteractive {
		flags = append(flags, "--non-interactive")
	}
	self, err := menuSelf()
	rc := 127
	if err == nil {
		c.flush()
		rc, err = platform.RunForeground(context.Background(), self, append(flags, argv...))
		if err != nil {
			rc = 127
		}
	}
	if rc == 0 {
		return 0
	}
	c.warn("菜单操作 '" + strings.Join(argv, " ") + "' 执行失败（退出码: " + strconv.Itoa(rc) + "）")
	return rc
}
