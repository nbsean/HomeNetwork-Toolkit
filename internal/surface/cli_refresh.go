package surface

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nbsean/HomeNetwork-Toolkit/internal/platform"
	"github.com/nbsean/HomeNetwork-Toolkit/internal/runtime"
)

// v2.0.0 data refresh: `homenet refresh` (one run, what the cron line
// calls) and `homenet cron install|remove|status` (the weekly line in
// root's crontab, owned by homenet and recognised by its marker).

const cronMarker = runtime.CronMarker

func cronTab() string { return runtime.CronTab() }

// cronOffMarker records an explicit `cron remove` (the package postinst
// installs the line only without it).
func cronOffMarker() string { return filepath.Join(platform.EtcDir(), "data-refresh-off") }

func cmdRefresh(c *cli, args []string) int {
	if len(args) != 0 {
		c.err("用法: homenet refresh")
		return 1
	}
	e := c.newEngine()
	defer e.Close()
	code, st := e.DataRefresh(context.Background())
	c.log("[data-refresh] GeoIP/GeoSite: " + st.Geo + " · LightGBM: " + st.LGBM + map[bool]string{true: "", false: " · 原因: " + st.Reason}[st.Reason == ""])
	return code
}

// cronLine is the weekly line: a minute and an hour derived from the
// machine id (stable per router, spread across routers), Sunday.
func cronLine() string {
	b, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		b, _ = os.ReadFile("/proc/sys/kernel/random/boot_id")
	}
	v := uint32(2166136261) // FNV-1a (no extra stdlib package)
	for _, c := range b {
		v = (v ^ uint32(c)) * 16777619
	}
	minute, hour := v%60, 3+(v/60)%3 // 03:00-05:59
	return strconv.Itoa(int(minute)) + " " + strconv.Itoa(int(hour)) + " * * 0 /usr/bin/homenet refresh >/dev/null 2>&1 " + cronMarker
}

func cmdCron(c *cli, args []string) int {
	sub := argOr(args, 0, "")
	if len(args) != 1 || (sub != "install" && sub != "remove" && sub != "status") {
		c.err("用法: homenet cron install | remove | status")
		return 1
	}
	path := cronTab()
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		c.err("无法读取 " + path)
		return 1
	}
	var keep []string
	var mine string
	for _, l := range textLines(string(b)) {
		if strings.HasSuffix(strings.TrimSpace(l), cronMarker) {
			mine = l
			continue
		}
		keep = append(keep, l)
	}
	switch sub {
	case "status":
		if mine == "" {
			c.log("[cron] 每周数据更新：未安装")
		} else {
			c.log("[cron] 每周数据更新：已安装（" + strings.TrimSuffix(mine, " "+cronMarker) + "）")
		}
		return 0
	case "remove":
		_ = platform.WriteFileAtomic(cronOffMarker(), []byte("1\n"), 0o600) // opt-out survives upgrades
	case "install":
		os.Remove(cronOffMarker())
		if mine != "" {
			keep = append(keep, mine) // keep the existing time
		} else {
			keep = append(keep, cronLine())
		}
	}
	text := strings.Join(keep, "\n")
	if text != "" {
		text += "\n"
	}
	if text == string(b) {
		c.log("[cron] 无需修改")
		return 0
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil || platform.WriteFileAtomic(path, []byte(text), 0o600) != nil {
		c.err("无法写入 " + path)
		return 1
	}
	if _, _, _, err := (platform.ExecRunner{}).Run(context.Background(), "/etc/init.d/cron", []string{"reload"}, nil); err != nil {
		c.warn("[cron] 已写入，但 cron 服务重载失败（下次重启后生效）")
	}
	c.log("[cron] 每周数据更新：" + map[string]string{"install": "已安装", "remove": "已移除"}[sub])
	return 0
}

// refreshDoctorLine is doctor's data refresh status line.
func refreshDoctorLine(c *cli) {
	b, _ := os.ReadFile(cronTab())
	cron := strings.Contains(string(b), cronMarker)
	st, ok := runtime.ReadDataRefresh(platform.EtcDir())
	switch {
	case !ok:
		c.log("[数据更新] 尚未运行 · 每周任务" + map[bool]string{true: "已安装", false: "未安装"}[cron])
	case st.Reason != "" && st.Reason != "unmanaged":
		c.warn("[数据更新] 上次 " + st.At + "：GeoIP/GeoSite " + st.Geo + "，LightGBM " + st.LGBM + "（" + st.Reason + "，现有文件保持不变）")
	default:
		c.log("[数据更新] 上次 " + st.At + "：GeoIP/GeoSite " + st.Geo + "，LightGBM " + st.LGBM + " · 每周任务" + map[bool]string{true: "已安装", false: "未安装"}[cron])
	}
}
