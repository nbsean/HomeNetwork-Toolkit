#!/bin/sh
# HomeNetwork Toolkit VPS cleanup script: the two operator-only cleanup modes
# of the retired one-click deployment.
#
# v3.0.0 retired the one-click *deployment* (its CLI and rpcd entry points are
# gone); this file stays because removing an existing one-click host node still
# needs it. The router uploads it next to node-manager.sh when it removes such
# a node, and node-manager.sh runs:
#   deploy-node.sh --remove vless-reality|hysteria2|vless-ws-tls [--vps-id ID]
#   deploy-node.sh --uninstall [--purge-tls]
#
# --remove stops and disables exactly one protocol's unit, rebuilds the
# client-only export from the remaining nodes (or deletes it on the last
# node), then deletes that protocol's config, credentials and fragment; the
# shared xray binary, xray.installed and the script stay while another
# protocol is deployed (an operator-supplied vless-ws-tls certificate is
# never deleted unless --purge-tls is given). --uninstall removes every
# protocol and then every other homenet-managed file, and rmdirs each managed
# directory only when empty.
#
# Both modes are idempotent, hold an exclusive lock in the state dir and never
# touch the firewall. Never run a cleanup while the router manages the node,
# or two cleanups concurrently (the lock only serialises cleanups).
#
# HOMENET_DEPLOY_ROOT prefixes every path (tests run in a temporary root); it
# is empty in production.
set -eu
umask 077


R="${HOMENET_DEPLOY_ROOT:-}"
SELF="$R/var/lib/homenet-deploy/deploy-node.sh"
STATE_DIR=${SELF%/*}
XRAY_DIR="$R/usr/local/lib/homenet-xray"
CONF_DIR="$R/etc/homenet-xray"
EXPORT="$R/etc/homenet-export/nodes.v1.json"
EXPORT_DIR=${EXPORT%/*}
# the closed protocol set of the cleanup modes
PROTOS="vless-reality hysteria2 vless-ws-tls"

say() { printf 'homenet-deploy: %s\n' "$1"; }
die() { printf 'homenet-deploy: ERROR %s\n' "$1" >&2; exit 1; }

is_num() { case "$1" in ''|*[!0-9]*|0*) return 1 ;; esac; [ ${#1} -le 10 ]; }
neutral() { case "$(printf '%s' "$1" | tr 'A-Z' 'a-z')" in *acme*|*cert*|*priv*|*key*|*fullchain*|*begin*) return 1 ;; esac; }
# hy2_name <s>: a hysteria2 certificate name. vault.ValidDomain (1-253
# bytes, labels of 1-63 [a-z0-9-] without a leading or trailing '-', no
# empty label) plus: lowercase only (uppercase is rejected, not folded, so
# the certificate and the export carry the same bytes), 2+ labels, a
# non-numeric last label (no IP literal) and neutral. The explicit
# character list rejects any metacharacter, quote, space, control or
# non-ASCII byte before the value is used anywhere.
hy2_name() {
	case "$1" in
		''|*[!abcdefghijklmnopqrstuvwxyz0123456789.-]*|.*|*.|*..*|-*|*-|*.-*|*-.*) return 1 ;;
		*.*) ;;
		*) return 1 ;;
	esac
	[ ${#1} -le 253 ] || return 1
	case "${1##*.}" in *[!0123456789]*) ;; *) return 1 ;; esac
	rest=$1
	while :; do
		lab=${rest%%.*}
		[ ${#lab} -le 63 ] || return 1
		[ "$lab" = "$rest" ] && break
		rest=${rest#*.}
	done
	neutral "$1"
}
# ws_path <s>: a vless-ws-tls request path (mirrored by the router's
# nezha.wsPath): '/' then 0-63 bytes of [A-Za-z0-9._-] segments separated
# by single '/', no '..' and neutral. Metacharacters, quotes, spaces,
# '?', '#', '%' and non-ASCII bytes are rejected before any use.
ws_path() {
	case "$1" in
		/*) ;;
		*) return 1 ;;
	esac
	case "$1" in
		*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*|*//*|*..*) return 1 ;;
	esac
	[ ${#1} -le 64 ] && neutral "$1"
}
# abs_file <s>: an operator certificate / key path override: absolute,
# [A-Za-z0-9._/-] only, no '..', at most 200 bytes.
abs_file() {
	case "$1" in
		/*) ;;
		*) return 1 ;;
	esac
	case "$1" in
		*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*|*..*|*/) return 1 ;;
	esac
	[ ${#1} -le 200 ]
}
precheck_cleanup() {
	for t in sha256sum awk sed grep date systemctl; do
		command -v "$t" >/dev/null 2>&1 || die "missing tool: $t"
	done
}

# ---- 0. upgrade: seed node.<proto>.json from an existing export ----
# deploy-vless-reality.sh (homenet 1.0.0-9..16) wrote nodes.v1.json and
# reality.env but no node.<proto>.json. Before the export is rebuilt, every
# node of such an export becomes its protocol's fragment, byte for byte, so
# no node is dropped. The export must be the one line this script family
# writes and match its nodes_sha256, else exit with nothing changed.
# Idempotent: node.migrating marks a seeding in progress; an interrupted
# one is redone from the unchanged export on the next run. Cleanup runs the
# same seeding before removing anything, so the other protocol's node is
# never lost.
SEED="$STATE_DIR/node.migrating"
has_frag() {
	for f in "$STATE_DIR"/node.*.json; do [ -f "$f" ] && return 0; done
	return 1
}
# seed_nodes check|write: validate (check) or write (write) every node.
seed_nodes() {
	SEEN=" "
	while IFS= read -r n; do
		printf '%s\n' "$n" | grep -Eq '^\{"[a-z_]+":"[A-Za-z0-9._:/-]*"(,"[a-z_]+":"[A-Za-z0-9._:/-]*")*\}$' \
			|| die "existing export has an unreadable node; not migrated, nothing changed"
		p=$(printf '%s\n' "$n" | sed -n 's/.*,"protocol":"\([a-z0-9-]*\)",.*/\1/p')
		k=$(printf '%s\n' "$n" | sed 's#"\([a-z_]*\)":"[A-Za-z0-9._:/-]*"#\1#g')
		m=$(printf '%s\n' "$n" | sed -n 's/.*,"name":"\([a-z0-9_]\{1,24\}\)",.*/\1/p')
		case "$p:$k" in
			"vless-reality:{fingerprint,flow,name,port,protocol,public_key,region,server,short_id,sni,uuid}") ;;
			"hysteria2:{fingerprint,name,password,port,protocol,region,server,sni}") ;;
			"vless-ws-tls:{fingerprint,host,name,path,port,protocol,region,server,transport,uuid}") ;;
			*) die "existing export has an unknown node; not migrated, nothing changed" ;;
		esac
		[ -n "$m" ] || die "existing export has an unreadable node; not migrated, nothing changed"
		case "$SEEN" in
			*" $p "*|*" name=$m "*) die "existing export has a duplicate protocol or name; not migrated, nothing changed" ;;
		esac
		SEEN="$SEEN$p name=$m "
		if [ -n "$NAME" ]; then
			# the cross-protocol name rule, before anything is written
			[ "$p" = "$PROTO" ] || [ "$m" != "$NAME" ] || die "node name already used by another protocol"
		fi
		if [ "$1" = write ]; then
			printf '%s\n' "$n" > "$STATE_DIR/node.$p.json.tmp"
			chmod 600 "$STATE_DIR/node.$p.json.tmp"
			mv -f "$STATE_DIR/node.$p.json.tmp" "$STATE_DIR/node.$p.json"
		fi
	done <<EOF
$SEEDS
EOF
}
migrate() {
	if [ -f "$EXPORT" ] && { [ -f "$SEED" ] || ! has_frag; }; then
		[ "$(awk 'END {print NR}' "$EXPORT")" = 1 ] || die "existing export is not readable; not migrated, nothing changed"
		OLD=$(cat "$EXPORT")
		ONODES=$(printf '%s\n' "$OLD" | sed -n 's/^{"schema":"homenet\.node-export","version":1,"vps_id":[1-9][0-9]\{0,9\},"generated_at":"[0-9TZ:-]\{20\}","nodes":\(\[{.*}]\),"nodes_sha256":"[0-9a-f]\{64\}"}$/\1/p')
		OSUM=$(printf '%s\n' "$OLD" | sed -n 's/.*,"nodes_sha256":"\([0-9a-f]\{64\}\)"}$/\1/p')
		[ -n "$ONODES" ] && [ -n "$OSUM" ] || die "existing export is not readable; not migrated, nothing changed"
		[ "$(printf '%s' "$ONODES" | sha256sum | awk '{print $1}')" = "$OSUM" ] \
			|| die "existing export nodes_sha256 mismatch; not migrated, nothing changed"
		SEEDS=$(printf '%s\n' "$ONODES" | awk '{s = substr($0, 2, length($0) - 2)
			while ((i = index(s, "},{")) > 0) {print substr(s, 1, i); s = substr(s, i + 2)}
			print s}')
		seed_nodes check
		mkdir -p "$STATE_DIR"
		chmod 700 "$STATE_DIR"
		: > "$SEED"
		seed_nodes write
		rm -f "$SEED"
		say "existing export migrated to per-protocol state"
	fi
}

# ---- exclusive cleanup lock (cleanup modes only; deploy never takes it) ----
LOCK="$STATE_DIR/cleanup.lock"
LOCK_HELD=""
# The lock is the directory $LOCK holding its owner's pid. A lock whose pid
# file is missing, empty or not a number is treated as held (refused,
# nothing changed): mkdir and the pid write are two steps, so it may belong
# to a cleanup that has just started; if no cleanup is running, the
# operator removes it by hand. A lock whose pid is dead is stale and is
# stolen atomically: rename(2) of $LOCK succeeds for one contender only,
# and the moved directory must still carry the dead pid that was observed
# (else it is put back and nothing changes); then a fresh mkdir, which
# fails if another cleanup got there first. Putting back never moves a
# directory onto $LOCK (`mv dir existing_dir` would nest it): it is a fresh
# `mkdir $LOCK` (fails if a lock appeared meanwhile) and only then the pid
# file moved into it; when the mkdir fails the newer lock wins and the
# moved-away one is deleted. Either way nothing else changes. The pid file
# is created exclusively (noclobber) and re-read, so one cleanup owns the
# lock.
acquire_lock() {
	mkdir -p "$STATE_DIR"
	chmod 700 "$STATE_DIR"
	if ! mkdir "$LOCK" 2>/dev/null; then
		pid=$(cat "$LOCK/pid" 2>/dev/null || true)
		case "$pid" in
			''|*[!0-9]*) die "cleanup lock $LOCK has no valid pid: if no cleanup is running, remove it by hand; nothing changed" ;;
		esac
		if kill -0 "$pid" 2>/dev/null; then
			die "another cleanup is already running (pid $pid); nothing changed"
		fi
		STALE="$LOCK.stale.$$"
		rm -rf "$STALE"
		mv "$LOCK" "$STALE" 2>/dev/null || die "another cleanup is already running; nothing changed"
		spid=$(cat "$STALE/pid" 2>/dev/null || true)
		if [ "$spid" != "$pid" ]; then
			# not the stale lock observed: another cleanup replaced it; put
			# its pid back without ever nesting (mkdir fails if $LOCK exists)
			if mkdir "$LOCK" 2>/dev/null; then
				mv -f "$STALE/pid" "$LOCK/pid" 2>/dev/null || true
			fi
			rm -rf "$STALE"
			die "another cleanup is already running; nothing changed"
		fi
		rm -rf "$STALE"
		mkdir "$LOCK" 2>/dev/null || die "another cleanup is already running; nothing changed"
	fi
	(set -C; printf '%s\n' "$$" > "$LOCK/pid") 2>/dev/null || die "cleanup lock taken by another cleanup; nothing changed"
	[ "$(cat "$LOCK/pid" 2>/dev/null || true)" = "$$" ] || die "cleanup lock lost to another cleanup; nothing changed"
	LOCK_HELD=1
	trap release_lock EXIT
}
# release_lock: removes the lock only while it still carries this pid.
release_lock() {
	if [ -n "$LOCK_HELD" ]; then
		if [ "$(cat "$LOCK/pid" 2>/dev/null || true)" = "$$" ]; then
			rm -rf "$LOCK" 2>/dev/null || true
		fi
		LOCK_HELD=""
	fi
}

# ---- cleanup helpers ----
# export_vps_id: the vps_id of a one-line, schema-matching export, or empty.
export_vps_id() {
	[ -f "$EXPORT" ] || return 0
	sed -n 's/^{"schema":"homenet\.node-export","version":1,"vps_id":\([1-9][0-9]\{0,9\}\),"generated_at":"[0-9TZ:-]\{20\}","nodes":\[{.*}],"nodes_sha256":"[0-9a-f]\{64\}"}$/\1/p' "$EXPORT"
}
# rebuild_export <vps_id>: write the export from NEW_NODES (HAVE_NODES says
# whether any remain), atomically, same canonical format as the deploy path.
rebuild_export() {
	EVID="$1"
	if [ "$HAVE_NODES" = 0 ]; then
		# last node removed: the schema requires 1..16 nodes, so delete
		if [ -f "$EXPORT" ]; then
			rm -f "$EXPORT" "$EXPORT.tmp"
			say "last node removed: export deleted"
		fi
		return 0
	fi
	SUM=$(printf '%s' "$NEW_NODES" | sha256sum | awk '{print $1}')
	say "export nodes left: $NODES_LEFT"
	if [ -f "$EXPORT" ] && grep -q "\"nodes_sha256\":\"$SUM\"" "$EXPORT" && grep -q "\"vps_id\":$EVID," "$EXPORT"; then
		say "export unchanged"
	else
		mkdir -p "$EXPORT_DIR"
		NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
		printf '{"schema":"homenet.node-export","version":1,"vps_id":%s,"generated_at":"%s","nodes":%s,"nodes_sha256":"%s"}\n' \
			"$EVID" "$NOW" "$NEW_NODES" "$SUM" > "$EXPORT.tmp"
		chmod 600 "$EXPORT.tmp"
		mv -f "$EXPORT.tmp" "$EXPORT"
		say "export written"
	fi
}
# remove_protocol <proto>: one protocol, safety order (validate -> unit ->
# export -> files). Idempotent.
remove_protocol() {
	PROTO_="$1"
	case "$PROTO_" in
		vless-reality) CONF_NAME="vless-reality.json"; UNIT_NAME="homenet-xray-reality.service" ;;
		hysteria2) CONF_NAME="hysteria2.json"; UNIT_NAME="homenet-xray-hy2.service" ;;
		vless-ws-tls) CONF_NAME="vless-ws-tls.json"; UNIT_NAME="homenet-xray-wstls.service" ;;
	esac
	CONF="$CONF_DIR/$CONF_NAME"
	UNIT="$R/etc/systemd/system/$UNIT_NAME"
	FRAG="$STATE_DIR/node.$PROTO_.json"

	PRESENT=0
	if [ -f "$UNIT" ] || [ -f "$UNIT.tmp" ] || [ -f "$UNIT.bak" ] \
		|| [ -f "$CONF" ] || [ -f "$CONF.tmp" ] || [ -f "$CONF.bak" ] \
		|| [ -f "$FRAG" ] || [ -f "$FRAG.tmp" ]; then
		PRESENT=1
	fi
	if [ "$PROTO_" = vless-reality ]; then
		if [ -f "$STATE_DIR/reality.env" ] || [ -f "$STATE_DIR/reality.env.tmp" ]; then
			PRESENT=1
		fi
	elif [ "$PROTO_" = vless-ws-tls ]; then
		if [ -f "$STATE_DIR/wstls.env" ] || [ -f "$STATE_DIR/wstls.env.tmp" ] || [ -f "$STATE_DIR/wstls.ok" ] || [ -f "$STATE_DIR/wstls.tls" ]; then
			PRESENT=1
		fi
	else
		if [ -f "$STATE_DIR/hysteria2.env" ] || [ -f "$STATE_DIR/hy2.crt" ] || [ -f "$STATE_DIR/hy2.key" ] || [ -f "$STATE_DIR/hy2.ok" ]; then
			PRESENT=1
		fi
		for d in "$STATE_DIR"/.hy2.*; do
			[ -d "$d" ] && PRESENT=1
		done
	fi
	if [ "$PRESENT" = 0 ]; then
		say "nothing to remove for $PROTO_"
		return 0
	fi

	# remaining fragments (fixed order), excluding the target
	NEW_NODES="" HAVE_NODES=0 NODES_LEFT=0
	for p in $PROTOS; do
		[ "$p" = "$PROTO_" ] && continue
		if [ -f "$STATE_DIR/node.$p.json" ]; then
			NEW_NODES="$NEW_NODES${NEW_NODES:+,}$(cat "$STATE_DIR/node.$p.json")"
			HAVE_NODES=1
			NODES_LEFT=$((NODES_LEFT + 1))
		fi
	done
	NEW_NODES="[$NEW_NODES]"

	EXVID="${VPS_ID:-}"
	if [ -z "$EXVID" ]; then
		EXVID=$(export_vps_id)
	fi
	if [ "$HAVE_NODES" = 1 ] && [ -z "$EXVID" ]; then
		die "cannot determine vps_id for the remaining node(s); pass --vps-id; nothing changed"
	fi

	# stop and disable the exact unit, then drop its files
	if [ -f "$UNIT" ] || systemctl cat "$UNIT_NAME" >/dev/null 2>&1; then
		systemctl stop "$UNIT_NAME" || die "systemctl stop $UNIT_NAME failed; nothing else changed"
		systemctl disable "$UNIT_NAME" >/dev/null 2>&1 || die "systemctl disable $UNIT_NAME failed; nothing else changed"
		rm -f "$UNIT" "$UNIT.tmp" "$UNIT.bak"
		systemctl daemon-reload || die "systemctl daemon-reload failed"
	fi

	# rebuild the export from the remaining nodes BEFORE deleting the target
	# fragment/credentials, so a crash here never resurrects the removed node
	rebuild_export "$EXVID"

	rm -f "$CONF" "$CONF.tmp" "$CONF.bak"
	rm -f "$FRAG" "$FRAG.tmp"
	if [ "$PROTO_" = vless-reality ]; then
		rm -f "$STATE_DIR/reality.env" "$STATE_DIR/reality.env.tmp"
	elif [ "$PROTO_" = vless-ws-tls ]; then
		# the UUID set only: the operator's certificate and key are theirs
		rm -f "$STATE_DIR/wstls.env" "$STATE_DIR/wstls.env.tmp" "$STATE_DIR/wstls.ok" "$STATE_DIR/wstls.tls"
	else
		rm -f "$STATE_DIR/hysteria2.env" "$STATE_DIR/hy2.crt" "$STATE_DIR/hy2.key" "$STATE_DIR/hy2.ok"
		rm -rf "$STATE_DIR"/.hy2.*
	fi
}
# ---- v1.3 B3c: acme-renew.sh leftovers (vless-ws-tls remove / uninstall) ----
# acme_hosts: the hosts whose pair --purge-tls may delete, read before the
# config goes: the acme-state.json host and the deployed config's default
# /etc/homenet-xray/tls/<host>.crt (each re-validated by hy2_name).
acme_hosts() {
	AHOSTS=""
	for h in $(sed -n 's/.*"host":"\([^"]*\)".*/\1/p' "$CONF_DIR/acme-state.json" 2>/dev/null) \
		$(sed -n 's|.*"certificateFile": "/etc/homenet-xray/tls/\([^"/]*\)\.crt".*|\1|p' "$CONF_DIR/vless-ws-tls.json" 2>/dev/null); do
		hy2_name "$h" && AHOSTS="$AHOSTS $h"
	done
	return 0
}
# remove_acme: stop, disable and delete homenet-acme-renew.{timer,service}
# and the one-shot homenet-acme-verify.{timer,service} (v2.3.2),
# the state file and the installed acme-renew.sh. The issued certificate
# and key stay unless --purge-tls. Idempotent; never touches the firewall.
remove_acme() {
	ARL=0
	for u in homenet-acme-renew.timer homenet-acme-renew.service homenet-acme-verify.timer homenet-acme-verify.service; do
		if [ -f "$R/etc/systemd/system/$u" ] || [ -f "$R/etc/systemd/system/$u.tmp" ]; then
			systemctl stop "$u" || die "systemctl stop $u failed"
			systemctl disable "$u" >/dev/null 2>&1 || die "systemctl disable $u failed"
			rm -f "$R/etc/systemd/system/$u" "$R/etc/systemd/system/$u.tmp"
			ARL=1
		fi
	done
	if [ "$ARL" = 1 ]; then
		systemctl daemon-reload || die "systemctl daemon-reload failed"
		say "certificate renewal timer removed"
	fi
	# a previous pair kept for the one-shot check (v2.3.2) is no longer needed
	for h in $AHOSTS; do rm -f "$CONF_DIR/tls/.$h.crt.prev" "$CONF_DIR/tls/.$h.key.prev"; done
	if [ -f "$CONF_DIR/acme-state.json" ] || [ -f "$STATE_DIR/acme-renew.sh" ]; then
		rm -f "$CONF_DIR/acme-state.json" "$CONF_DIR/acme-state.json.tmp" "$STATE_DIR/acme-renew.sh" "$STATE_DIR/acme-renew.sh.tmp" "$STATE_DIR/acme-renew.sh.new"
		say "certificate renewal state removed"
	fi
	if [ "$PURGE_TLS" = 1 ]; then
		for h in $AHOSTS; do
			T="$CONF_DIR/tls"
			if [ -f "$T/$h.crt" ] || [ -f "$T/$h.key" ]; then
				rm -f "$T/$h.crt" "$T/$h.key" "$T/.$h.crt.new" "$T/.$h.key.new" "$T/.$h.crt.prev" "$T/.$h.key.prev"
				say "tls certificate and key for $h purged"
			fi
		done
		rmdir "$CONF_DIR/tls" 2>/dev/null || true
	fi
}
# remove_shared: every other managed file first; the script itself and the
# lock go last, so a failure before that leaves the script for a rerun.
remove_shared() {
	rm -f "$XRAY_DIR/xray" "$XRAY_DIR/xray.new"
	rm -f "$EXPORT" "$EXPORT.tmp"
	rm -f "$STATE_DIR/deploy-vless-reality.sh"
	rm -f "$STATE_DIR/xray.installed"
	rm -f "$STATE_DIR/node.migrating"
	# stray router-upload staging copies (<script>.new) left when the
	# best-effort rm after a failed sha check also failed
	rm -f "$STATE_DIR/deploy-node.sh.new" "$STATE_DIR/acme-renew.sh.new"
	# xray download staging directories (mktemp -d .dl.XXXXXX) of an
	# interrupted deploy
	rm -rf "$STATE_DIR"/.dl.*
	# moved-away locks left by an interrupted stale-lock steal
	rm -rf "$STATE_DIR"/cleanup.lock.stale.*
	rm -f "$SELF"
	release_lock
	for d in "$STATE_DIR" "$CONF_DIR" "$EXPORT_DIR" "$XRAY_DIR"; do
		if rmdir "$d" 2>/dev/null; then
			say "removed empty directory $d"
		elif [ -d "$d" ]; then
			say "directory $d not empty: left in place"
		fi
	done
}
do_remove() {
	acquire_lock
	migrate
	if [ "$REMOVE" = vless-ws-tls ]; then acme_hosts; fi
	remove_protocol "$REMOVE"
	if [ "$REMOVE" = vless-ws-tls ]; then remove_acme; fi
	release_lock
	rmdir "$STATE_DIR" 2>/dev/null || true
	say "done"
}
do_uninstall() {
	acquire_lock
	migrate
	acme_hosts
	for p in $PROTOS; do
		remove_protocol "$p"
	done
	remove_acme
	remove_shared
	say "done"
}

# ---- arguments ----
MODE=deploy
PROTO="" NAME=""
for a in "$@"; do
	case "$a" in
		--remove|--uninstall) MODE=cleanup ;;
	esac
done

if [ "$MODE" = cleanup ]; then
	REMOVE="" VPS_ID="" HAVE_REMOVE=0 HAVE_UNINSTALL=0 HAVE_VPS_ID=0 PURGE_TLS=0
	while [ $# -gt 0 ]; do
		case "$1" in
			--purge-tls)
				# v1.3 B3c: also delete the vless-ws-tls certificate / key
				[ "$PURGE_TLS" = 0 ] || die "duplicate --purge-tls"
				PURGE_TLS=1
				shift
				;;
			--remove)
				[ $# -ge 2 ] || die "missing value for --remove"
				[ "$HAVE_REMOVE" = 0 ] || die "duplicate --remove"
				REMOVE=$2
				HAVE_REMOVE=1
				shift 2
				;;
			--uninstall)
				HAVE_UNINSTALL=1
				shift
				;;
			--vps-id)
				[ $# -ge 2 ] || die "missing value for --vps-id"
				[ "$HAVE_VPS_ID" = 0 ] || die "duplicate --vps-id"
				VPS_ID=$2
				HAVE_VPS_ID=1
				shift 2
				;;
			--protocol|--port|--sni|--dest|--node-name|--region|--host|--path|--transport|--tls-cert|--tls-key)
				die "cleanup flags cannot be mixed with deploy flags"
				;;
			*)
				die "unknown argument"
				;;
		esac
	done
	[ "$HAVE_REMOVE" = 1 ] || [ "$HAVE_UNINSTALL" = 1 ] || die "missing --remove or --uninstall"
	[ "$HAVE_REMOVE" = 1 ] && [ "$HAVE_UNINSTALL" = 1 ] && die "cannot combine --remove and --uninstall"
	if [ "$HAVE_UNINSTALL" = 1 ] && [ "$HAVE_VPS_ID" = 1 ]; then
		die "--vps-id is only valid with --remove"
	fi
	if [ "$HAVE_REMOVE" = 1 ]; then
		case "$REMOVE" in
			vless-reality|hysteria2|vless-ws-tls) ;;
			*) die "invalid --remove protocol" ;;
		esac
		if [ "$PURGE_TLS" = 1 ] && [ "$REMOVE" != vless-ws-tls ]; then
			die "--purge-tls is only valid with --remove vless-ws-tls or --uninstall"
		fi
	fi
	if [ "$HAVE_VPS_ID" = 1 ] && ! is_num "$VPS_ID"; then
		die "invalid --vps-id"
	fi
	precheck_cleanup
	if [ "$HAVE_UNINSTALL" = 1 ]; then
		do_uninstall
	else
		do_remove
	fi
	exit 0
fi

# v3.0.0: the deploy modes were retired with the one-click entry points. Anything
# that reaches this point carries no --remove / --uninstall, so fail loudly instead
# of exiting 0 for a no-op that a caller could mistake for a successful deploy.
die "the one-click deploy entry was retired in v3.0.0; create nodes in the console or with node-manager.sh (this script only accepts --remove / --uninstall)"
