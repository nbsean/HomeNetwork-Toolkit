// Package policy holds the snapshot / restore engine, the bounded YAML entry,
// the runtime endpoint parser and the shared status constants (UCI value
// enums, transaction phases, warning ids).
package policy

const (
	SchemaVersion = 1
	Source        = "ubus:homenet"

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
