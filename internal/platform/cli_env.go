package platform

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CLIEnv is the CLI environment seam set (blueprint §2.1.4), read once with
// the bash defaults. Process-internal state (lock held, tx active, ...) is
// deliberately absent: it is never derived from the environment.
type CLIEnv struct {
	OpenClashDir, SecDir, RuleDir, ConfigDir, BackupDir   string
	SecretsFile, LandingFile, HighRiskFile, TargetCfg     string
	StagingDir, CoreBin, CacheDB                          string
	KeepSnapshots, MinFreeMiB, ProbeAttempts              int
	ProbeURL, NodeProbeRetries, ProbeCurlBin              string
	OpenClashInit, NetworkInit, RestoreRoot, SnapshotRoot string
	ApplyAllowNonroot                                     bool
	HotReloadOff                                          bool   // v1.6.0 PR H: HOMENET_HOT_RELOAD=0 forces the restart path
	RequireWindow                                         bool   // v1.6.0 PR H: HOMENET_REQUIRE_WINDOW=1 (or the marker file) gates restart-class applies
	ApplyReadyTimeout, ApplySettleSecs                    string // raw; "" = unset
	ProbeServiceCmd, RuntimeActiveCfg, RuntimeCoreSmart   string
	RuntimeProcCmd, RuntimeProcRoot                       string
	RecoveryHealthAttempts, RecoveryHealthInterval        string // raw
	ProbeDatapathVerify                                   bool
	MainTpl                                               string
	MemWarnMB, SecretsTpl                                 string // raw (doctor prints MEM_WARN_MB verbatim)
	SSHBin, VPSPullKey                                    string // pull-vps: ${SSH_BIN:-ssh}, ${VPS_PULL_KEY:-$SEC_DIR/vps_pull.key}
	EnvCheckCache                                         string // HOMENET_ENVCHECK_CACHE (doctor --env / sync refresh)
}

// DefaultShareDir is the packaged template location (blueprint §1.3).
const DefaultShareDir = "/usr/share/homenet"

// Env-check host locations: the cache (HOMENET_ENVCHECK_CACHE overrides it)
// and the fixed OpenWrt paths the read-only environment check inspects
// (runtime joins them under an injected root, "/" in production).
const (
	DefaultEnvCheckCache = "/tmp/homenet/envcheck.json"
	HostOverlayDir       = "/overlay"
	HostTmpDir           = "/tmp"
	HostOpkgInfo         = "/usr/lib/opkg/info"
	HostCABundle         = "/etc/ssl/certs/ca-certificates.crt"
	HostUCIOpenClash     = "/etc/config/openclash"
	HostSysModule        = "/sys/module"
	HostLibModules       = "/lib/modules"
)

// mainTplDefault implements the §1.3 lookup order: MAIN_TPL >
// $HOMENET_SHARE_DIR/openclash/... > /usr/share/homenet/openclash/...
func mainTplDefault() string {
	return envDefault("MAIN_TPL", filepath.Join(ShareDir(), "openclash", "OpenClash-v3.1.2-Final.example.yaml"))
}

// ShareDir is $HOMENET_SHARE_DIR, else /usr/share/homenet (blueprint §1.3).
func ShareDir() string { return envDefault("HOMENET_SHARE_DIR", DefaultShareDir) }

func envDefault(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(k)))
	if err != nil {
		return def
	}
	return n
}

// LoadCLIEnv mirrors the bash `${VAR:-default}` block (homenet:14-36,
// 412-417 and the call-site defaults).
func LoadCLIEnv() CLIEnv {
	oc := envDefault("OPENCLASH_DIR", "/etc/openclash")
	sec := envDefault("SEC_DIR", filepath.Join(oc, "sec_providers"))
	cfgDir := envDefault("CONFIG_DIR", filepath.Join(oc, "config"))
	e := CLIEnv{
		OpenClashDir: oc, SecDir: sec,
		RuleDir:      envDefault("RULE_DIR", filepath.Join(oc, "rule_provider")),
		ConfigDir:    cfgDir,
		BackupDir:    envDefault("BACKUP_DIR", "/root/openclash_backups"),
		SecretsFile:  envDefault("SECRETS_FILE", filepath.Join(sec, "secrets.yaml")),
		LandingFile:  envDefault("LANDING_FILE", filepath.Join(sec, "landing_nodes.yaml")),
		HighRiskFile: envDefault("HIGH_RISK_FILE", filepath.Join(sec, "high_risk_custom.yaml")),
		TargetCfg:    envDefault("TARGET_CFG", filepath.Join(cfgDir, "OpenClash-v3.1.2-Final.yaml")),
		StagingDir:   envDefault("STAGING_DIR", filepath.Join(sec, ".staging")),
		CoreBin:      envDefault("CORE_BIN", filepath.Join(oc, "core", "clash_meta")),
		CacheDB:      envDefault("CACHE_DB", filepath.Join(oc, "cache.db")),

		KeepSnapshots: envInt("KEEP_SNAPSHOTS", 2), MinFreeMiB: envInt("MIN_FREE_MIB", 8),
		ProbeAttempts: envInt("PROBE_ATTEMPTS", 3),
		ProbeURL:      envDefault("PROBE_URL", "https://www.gstatic.com/generate_204"),

		NodeProbeRetries: os.Getenv("NODE_PROBE_RETRIES"), ProbeCurlBin: os.Getenv("PROBE_CURL_BIN"),
		OpenClashInit: envDefault("OPENCLASH_INIT", "/etc/init.d/openclash"),
		NetworkInit:   envDefault("NETWORK_INIT", "/etc/init.d/network"),
		RestoreRoot:   envDefault("RESTORE_ROOT", "/"), SnapshotRoot: envDefault("SNAPSHOT_ROOT", "/"),

		ApplyAllowNonroot: os.Getenv("APPLY_ALLOW_NONROOT") == "1",
		HotReloadOff:      os.Getenv("HOMENET_HOT_RELOAD") == "0",
		RequireWindow:     os.Getenv("HOMENET_REQUIRE_WINDOW") == "1",
		ApplyReadyTimeout: os.Getenv("APPLY_READY_TIMEOUT"), ApplySettleSecs: os.Getenv("APPLY_SETTLE_SECS"),
		ProbeServiceCmd: os.Getenv("PROBE_SERVICE_CMD"), RuntimeActiveCfg: os.Getenv("RUNTIME_ACTIVE_CFG"),
		RuntimeCoreSmart: os.Getenv("RUNTIME_CORE_SMART"), RuntimeProcCmd: os.Getenv("RUNTIME_PROC_CMD"),
		RuntimeProcRoot: envDefault("RUNTIME_PROC_ROOT", "/proc"),

		RecoveryHealthAttempts: os.Getenv("RECOVERY_HEALTH_ATTEMPTS"),
		RecoveryHealthInterval: os.Getenv("RECOVERY_HEALTH_INTERVAL"),
		ProbeDatapathVerify:    os.Getenv("PROBE_DATAPATH_VERIFY") == "1",
		MainTpl:                mainTplDefault(),
		MemWarnMB:              envDefault("MEM_WARN_MB", "24"),
		SecretsTpl:             envDefault("SECRETS_TPL", filepath.Join(ShareDir(), "openclash", "secrets.example.yaml")),
		SSHBin:                 envDefault("SSH_BIN", "ssh"),
		VPSPullKey:             envDefault("VPS_PULL_KEY", filepath.Join(sec, "vps_pull.key")),
		EnvCheckCache:          envDefault("HOMENET_ENVCHECK_CACHE", DefaultEnvCheckCache),
	}
	return e
}
