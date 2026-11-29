// Package policy is the single source of truth for the strategy-audit names,
// expected filters, UCI value enums and JSON schema constants. Everything else
// must read these values from here rather than redefining them.
package policy

const (
	SchemaVersion = 1
	Source        = "ubus:homenet"

	// PoolDirect / PoolRelay are the full config group names (emoji) used for
	// exact matching in the audit parser; the JSON object keys are the ASCII
	// names below (see Key*).
	PoolDirect = "🛡️ 自建直连"
	PoolRelay  = "🛡️ 自建中转"

	GroupPayPal = "💳 跨区支付（PayPal）"
	GroupRisk   = "🔒 高风险定制"
	GroupAI     = "🤖 AI 服务"

	ExpectDirectFilter = `^([A-Z]{2}-)?Self-Direct-`
	ExpectRelayFilter  = `^([A-Z]{2}-)?Self-Relay-`

	// ASCII JSON keys emitted for pools and sensitive groups (jshn normalises
	// equal-length CJK keys to the same shell variable name, so keys are ASCII
	// and the full group name travels in a `name` field).
	KeyDirect = "direct"
	KeyRelay  = "relay"
	KeyPayPal = "paypal"
	KeyRisk   = "risk"
	KeyAI     = "ai"

	MaxSnapshotsDefault = 50
)

// UCI field enums (whitelist): a value outside the enum is rejected (-> null).
var (
	UCIFlagValues        = map[string]bool{"0": true, "1": true}
	UCICoreTypeValues    = map[string]bool{"Meta": true, "Premium": true, "Dev": true, "TUN": true, "Game": true, "Smart": true}
	UCIOperationModeVals = map[string]bool{"fake-ip": true, "redir-host": true, "compatible": true}
)

// TxPhaseValues is the whitelist of accepted transaction phases.
var TxPhaseValues = map[string]bool{
	"RECOVERING": true, "RECOVERY_FAILED": true, "PENDING_STOP": true,
	"CLEANING_CACHE": true, "PROMOTING": true, "UCI_COMMITTING": true,
	"STARTING": true, "PROBING": true, "COMMITTING": true,
}

// WarningIDs is the closed set of warnings status may emit.
var WarningIDs = map[string]bool{
	"uci_unavailable": true, "meminfo_unavailable": true,
	"dmesg_unavailable": true, "tx_state_unreadable": true,
}
