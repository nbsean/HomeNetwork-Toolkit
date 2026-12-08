#!/bin/sh
# HomeNetwork Toolkit one-click VPS deploy: idempotent VLESS-Reality,
# Hysteria2 or VLESS-WS/XHTTP-TLS node, plus two operator-only cleanup modes.
#
# Pushed to the VPS by the router (`task_start_vps_deploy`, Nezha MCP
# fs.write) as /var/lib/homenet-deploy/deploy-node.sh and run by
# server.exec with a fixed command template:
#   deploy-node.sh --protocol vless-reality|hysteria2 --port P --sni S \
#     --dest H:P --node-name N --region R --vps-id ID
# (hysteria2: --sni '' --dest '', the certificate name is generated here)
#   deploy-node.sh --protocol vless-ws-tls --port P --host H --path /P \
#     --transport ws|xhttp --node-name N --region R --vps-id ID
# (v1.3 B2: VLESS over WebSocket or XHTTP with TLS, meant to sit behind a
# CDN; H is the CDN / own domain, the TLS certificate is the operator's own
# certificate for H, see step 2w; never a self-signed one).
# It never runs on the router. An operator running it by hand on the VPS
# may pass a hysteria2 certificate name instead: --sni <hostname> (see
# step 2; the router itself always sends --sni '' for hysteria2).
#
# Cleanup (run manually by an operator on the VPS only; the router never
# sends these flags and LuCI exposure is out of scope for now):
#   deploy-node.sh --remove vless-reality|hysteria2|vless-ws-tls [--vps-id ID]
#   deploy-node.sh --uninstall
# --remove stops and disables exactly one protocol's unit, rebuilds the
# client-only export from the remaining nodes (or deletes it on the last
# node), then deletes that protocol's config, credentials and fragment; the
# shared xray binary, xray.installed and the script stay while another
# protocol is deployed (an operator-supplied vless-ws-tls certificate is
# never deleted). --uninstall removes every protocol and then every
# other homenet-managed file, and rmdirs each managed directory only when
# empty. Both modes are idempotent, hold an exclusive lock in the state dir
# and never touch the firewall. Never run a cleanup while the router is
# deploying, or two cleanups concurrently (the lock only serialises
# cleanups).
#
# Deploy does (every step is a no-op when nothing changed):
#   1. installs the pinned Xray release after checking the official
#      .dgst SHA2-256 of the release zip (mismatch: exit, nothing installed);
#   2. keeps (or creates once) the node secrets in 0600 files below the
#      0700 state directory; private keys never leave this host and are
#      never printed. vless-reality: X25519 key pair, UUID, short id.
#      hysteria2: a random neutral host name (8-12 [a-z0-9], ".internal";
#      sets made by older versions with ".local" names are kept), a
#      self-signed certificate for it made by `xray tls cert` (10 years,
#      xray only), the 32-byte base64url auth; the pin is the leaf DER
#      SHA-256 from `xray tls hash`. Reuse, never silent rotation: delete
#      the state files to rotate. The hysteria2 set is built in a staging
#      directory and sealed by hy2.ok (written last); a set that is not
#      sealed or does not match it is never reused but replaced.
#      --sni '' keeps any valid sealed set (whatever its name); --sni X
#      (operator only: lowercase DNS name of 2+ labels, no IP literal)
#      keeps a sealed set named X and otherwise replaces the whole set
#      with one named X (new pin and auth: clients must re-import);
#  2w. vless-ws-tls: the UUID set (wstls.env, sealed by wstls.ok) is made
#      once and kept; the TLS certificate and key are the operator's own
#      for --host, at /etc/homenet-xray/tls/<host>.crt / .key (operator
#      override: --tls-cert / --tls-key, absolute paths; the router never
#      sends them). A missing or unreadable pair fails closed: no
#      self-signed certificate is ever made for CDN mode. tls_cert_hook is
#      the single point where B3's VPS-side ACME will issue / renew it;
#   3. writes the protocol's own config (/etc/homenet-xray/<proto>.json)
#      and unit (homenet-xray-reality / homenet-xray-hy2), keeping a .bak of
#      a changed file, restarts only when one of them changed and checks the
#      listening port (tcp / udp). hysteria2 also reports, read-only, whether
#      a host firewall (ufw / nft / iptables) admits udp/<port>:
#      "firewall: ok|action_required|unknown udp/<port>". The firewall is
#      never changed;
#   4. writes the client-only export /etc/homenet-export/nodes.v1.json
#      (0600, atomic; see docs/nezha-export.md) with nodes_sha256: one node
#      per deployed protocol (vless-reality first), no key or certificate.
#      It is rebuilt from node.<proto>.json; an export of the older
#      deploy-vless-reality.sh (no such file) is first migrated (step 0).
# The last stdout line on success is "homenet-deploy: done".
#
# HOMENET_DEPLOY_ROOT prefixes every path (tests run in a temporary root);
# it is empty in production.
set -eu
umask 077

XRAY_VERSION="v26.11.9"
XRAY_SHA256_64="b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"
XRAY_SHA256_ARM64="64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be"
XRAY_BASE="https://github.com/XTLS/Xray-core/releases/download"

R="${HOMENET_DEPLOY_ROOT:-}"
SELF="$R/var/lib/homenet-deploy/deploy-node.sh"
STATE_DIR=${SELF%/*}
XRAY_DIR="$R/usr/local/lib/homenet-xray"
XRAY_BIN="$XRAY_DIR/xray"
CONF_DIR="$R/etc/homenet-xray"
EXPORT="$R/etc/homenet-export/nodes.v1.json"
EXPORT_DIR=${EXPORT%/*}

say() { printf 'homenet-deploy: %s\n' "$1"; }
die() { printf 'homenet-deploy: ERROR %s\n' "$1" >&2; exit 1; }

is_num() { case "$1" in ''|*[!0-9]*|0*) return 1 ;; esac; [ ${#1} -le 10 ]; }
is_host() {
	case "$1" in ''|*[!A-Za-z0-9.-]*|.*|*.|*..*|-*|*-) return 1 ;; esac
	[ ${#1} -ge 3 ] && [ ${#1} -le 128 ]
}
# neutral: a generated value never trips the router's private-material scan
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
is_uuid() { printf '%s' "$1" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'; }
# The fixed protocol order of every export (vless-ws-tls appended last, so
# the earlier exports stay byte-identical).
PROTOS="vless-reality hysteria2 vless-ws-tls"

# ---- tool pre-checks: first, before anything is created or installed ----
# (Deploy checks ss, ip and cmp too; cleanup never uses them, so a cleanup
# runs even on a host without ss/ip/curl/unzip. A missing tool fails closed.)
precheck_deploy() {
	for t in sha256sum awk sed od head mktemp systemctl ss ip cmp; do
		command -v "$t" >/dev/null 2>&1 || die "missing tool: $t"
	done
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

# deploy: the tool pre-check comes first, before the deploy arguments are
# parsed (the scan above only selects the mode)
precheck_deploy

# ---- arguments (re-validated here; the router already checked them) ----
PROTO="" PORT="" SNI="" DEST="" NAME="" REGION="" VPS_ID=""
WHOST="" WPATH="" WTRANS="" WCERT="" WKEY=""
while [ $# -gt 0 ]; do
	[ $# -ge 2 ] || die "missing value for $1"
	case "$1" in
		--protocol) PROTO=$2 ;;
		--port) PORT=$2 ;;
		--sni) SNI=$2 ;;
		--dest) DEST=$2 ;;
		--node-name) NAME=$2 ;;
		--region) REGION=$2 ;;
		--vps-id) VPS_ID=$2 ;;
		--host) WHOST=$2 ;;
		--path) WPATH=$2 ;;
		--transport) WTRANS=$2 ;;
		--tls-cert) WCERT=$2 ;;
		--tls-key) WKEY=$2 ;;
		*) die "unknown argument" ;;
	esac
	shift 2
done

case "$PROTO" in
	vless-reality) CONF_NAME="vless-reality.json"; UNIT_NAME="homenet-xray-reality.service"; DESC="VLESS-Reality"; SSF="-Hltn" ;;
	hysteria2) CONF_NAME="hysteria2.json"; UNIT_NAME="homenet-xray-hy2.service"; DESC="Hysteria2"; SSF="-Hlun" ;;
	vless-ws-tls) CONF_NAME="vless-ws-tls.json"; UNIT_NAME="homenet-xray-wstls.service"; DESC="VLESS-WS-TLS"; SSF="-Hltn" ;;
	*) die "invalid --protocol" ;;
esac
CONF="$CONF_DIR/$CONF_NAME"
UNIT="$R/etc/systemd/system/$UNIT_NAME"
is_num "$PORT" && { [ "$PORT" -eq 443 ] || { [ "$PORT" -ge 1024 ] && [ "$PORT" -le 65535 ]; }; } || die "invalid --port"
if [ "$PROTO" != vless-ws-tls ] && [ -n "$WHOST$WPATH$WTRANS$WCERT$WKEY" ]; then
	die "--host, --path, --transport, --tls-cert and --tls-key are vless-ws-tls only"
fi
if [ "$PROTO" = vless-ws-tls ]; then
	# the router sends no --sni / --dest; the TLS name is --host
	[ -z "$SNI" ] || die "invalid --sni"
	[ -z "$DEST" ] || die "invalid --dest"
	hy2_name "$WHOST" || die "invalid --host"
	ws_path "$WPATH" || die "invalid --path"
	case "$WTRANS" in ws|xhttp) ;; *) die "invalid --transport" ;; esac
	[ -n "$WCERT" ] || WCERT="/etc/homenet-xray/tls/$WHOST.crt"
	[ -n "$WKEY" ] || WKEY="/etc/homenet-xray/tls/$WHOST.key"
	abs_file "$WCERT" || die "invalid --tls-cert"
	abs_file "$WKEY" || die "invalid --tls-key"
elif [ "$PROTO" = hysteria2 ]; then
	# '' (the router): keep or generate; a name: operator-only, see step 2
	[ -z "$SNI" ] || hy2_name "$SNI" || die "invalid --sni"
	[ -z "$DEST" ] || die "invalid --dest"
else
	is_host "$SNI" || die "invalid --sni"
	DEST_HOST=${DEST%:*}
	DEST_PORT=${DEST##*:}
	[ "$DEST_HOST:$DEST_PORT" = "$DEST" ] && is_host "$DEST_HOST" && is_num "$DEST_PORT" && [ "$DEST_PORT" -le 65535 ] || die "invalid --dest"
fi
case "$NAME" in ''|*[!a-z0-9_]*) die "invalid --node-name" ;; esac
[ ${#NAME} -le 24 ] || die "invalid --node-name"
case "$REGION" in HK|TW|JP|SG|US|KR|GB|DE) ;; *) die "invalid --region" ;; esac
is_num "$VPS_ID" || die "invalid --vps-id"

# ---- 2w (check). vless-ws-tls certificate: before anything changes ----
# tls_cert_hook is the single source of the vless-ws-tls TLS pair. B2: the
# operator's own certificate and key for --host must already exist (PEM,
# readable, non-empty); they are checked, never created, copied or
# deleted, and CDN mode never falls back to a self-signed certificate.
# B3 (VPS-side ACME) issues / renews the pair at this hook point.
# v1.3 B3c: vps/acme-renew.sh (operator-run, own ACME client) writes the
# pair to exactly this default path; this hook only checks it, unchanged.
# v1.3 A3h: the certificate's public key must be the key's (pair_ok), and
# after the unit (re)starts a bounded TLS handshake must present this
# certificate (tls_ok, step 3); both need openssl and timeout, used only
# for vless-ws-tls and only to check (never to create a certificate).
# pair_ok CRT KEY: the certificate's public key is the key's (never printed).
# Duplicated byte for byte in deploy-node.sh and acme-renew.sh (neither
# script sources the other): keep both copies in sync.
# enc_key KEY: a passphrase-protected PEM key (PKCS#8 or traditional). xray
# cannot load it, and openssl would ask for the passphrase: pair_ok refuses
# it first, and its pkey call reads an empty passphrase (-passin pass:)
# with stdin from /dev/null, so it never prompts.
enc_key() { grep -Eq '^-+BEGIN ENCRYPTED PRIVATE KEY|^Proc-Type: 4,ENCRYPTED' "$1" 2>/dev/null; }
pair_ok() {
	enc_key "$2" && return 1
	a=$(openssl x509 -noout -pubkey -in "$1" 2>/dev/null) || return 1
	b=$(openssl pkey -pubout -passin pass: -in "$2" </dev/null 2>/dev/null) || return 1
	[ -n "$a" ] && [ "$a" = "$b" ]
}
# tls_ok PORT HOST CRT: a real TLS handshake with 127.0.0.1:PORT (SNI
# HOST), bounded by timeout 5, completes and presents the installed leaf:
# sha256 of the DER of the peer certificate == that of CRT's first
# certificate. CA trust is not checked (the CA may be self-signed or the
# operator's own). Duplicated byte for byte in deploy-node.sh and
# acme-renew.sh (neither script sources the other): keep both in sync.
tls_ok() {
	tl_want=$(openssl x509 -in "$3" 2>/dev/null) || return 1
	tl_out=$(timeout 5 openssl s_client -connect "127.0.0.1:$1" -servername "$2" </dev/null 2>/dev/null) || return 1
	tl_got=$(printf '%s\n' "$tl_out" | openssl x509 2>/dev/null) || return 1
	{ [ -n "$tl_want" ] && [ -n "$tl_got" ]; } || return 1
	[ "$(printf '%s\n' "$tl_want" | openssl x509 -outform DER 2>/dev/null | sha256sum | awk '{print $1}')" \
		= "$(printf '%s\n' "$tl_got" | openssl x509 -outform DER 2>/dev/null | sha256sum | awk '{print $1}')" ]
}
tls_cert_hook() {
	if ! { [ -r "$R$WCERT" ] && [ -s "$R$WCERT" ] && grep -q '^-----BEGIN CERTIFICATE-----' "$R$WCERT"; }; then
		die "vless-ws-tls needs the operator's TLS certificate for --host at $WCERT (no self-signed certificate in CDN mode); nothing changed"
	fi
	if ! { [ -r "$R$WKEY" ] && [ -s "$R$WKEY" ] && grep -q '^-----BEGIN [A-Z ]*PRIVATE KEY-----' "$R$WKEY"; }; then
		die "vless-ws-tls needs the operator's TLS key for --host at $WKEY; nothing changed"
	fi
	for t in openssl timeout; do
		command -v "$t" >/dev/null 2>&1 || die "vless-ws-tls needs openssl and timeout to check the TLS pair and handshake (missing tool: $t); nothing changed"
	done
	if enc_key "$R$WKEY"; then
		die "vless-ws-tls key at $WKEY is passphrase-protected (xray needs an unencrypted key); nothing changed"
	fi
	if ! pair_ok "$R$WCERT" "$R$WKEY"; then
		die "vless-ws-tls certificate at $WCERT does not match the key at $WKEY; nothing changed"
	fi
}
if [ "$PROTO" = vless-ws-tls ]; then
	tls_cert_hook
fi

# ---- 0. upgrade: seed node.<proto>.json from an existing export ----
migrate
if [ ! -f "$EXPORT" ] && [ "$PROTO" != vless-reality ] && [ -f "$STATE_DIR/reality.env" ] && ! has_frag; then
	# an older vless-reality deployment whose export is gone: its node would
	# be lost from the new export, so refuse instead of guessing it
	die "vless-reality state without an export: redeploy --protocol vless-reality first; nothing changed"
fi

# node names are unique across the protocols of one export
for f in "$STATE_DIR"/node.*.json; do
	if [ -f "$f" ] && [ "$f" != "$STATE_DIR/node.$PROTO.json" ] && grep -q "\"name\":\"$NAME\"," "$f"; then
		die "node name already used by another protocol"
	fi
done
# TCP ports are unique across the TCP protocols (vless-reality and
# vless-ws-tls; v1.3 B2): a second unit could not bind a port the other
# one holds. hysteria2 is UDP and may reuse a TCP port number.
if [ "$PROTO" != hysteria2 ]; then
	for p in vless-reality vless-ws-tls; do
		f="$STATE_DIR/node.$p.json"
		if [ "$p" != "$PROTO" ] && [ -f "$f" ] && grep -q "\"port\":\"$PORT\"," "$f"; then
			die "tcp port $PORT already used by the $p node; pick another --port or --remove $p first; nothing changed"
		fi
	done
fi

mkdir -p "$STATE_DIR" "$XRAY_DIR" "$CONF_DIR" "$EXPORT_DIR" "$(dirname "$UNIT")"
chmod 700 "$STATE_DIR" "$CONF_DIR" "$EXPORT_DIR"

# ---- 1. pinned Xray ----
case "$(uname -m)" in
	x86_64|amd64) ASSET="Xray-linux-64.zip"; WANT=$XRAY_SHA256_64 ;;
	aarch64|arm64) ASSET="Xray-linux-arm64-v8a.zip"; WANT=$XRAY_SHA256_ARM64 ;;
	*) die "unsupported architecture" ;;
esac
MARK="$STATE_DIR/xray.installed"
if [ -x "$XRAY_BIN" ] && [ -f "$MARK" ] && [ "$(cat "$MARK")" = "$XRAY_VERSION $WANT" ]; then
	say "xray $XRAY_VERSION already installed"
	XRAY_CHANGED=0
else
	command -v curl >/dev/null 2>&1 || die "missing tool: curl"
	command -v unzip >/dev/null 2>&1 || die "missing tool: unzip"
	TMPD=$(mktemp -d "$STATE_DIR/.dl.XXXXXX")
	trap 'rm -rf "$TMPD"' EXIT
	curl -fsSL --proto =https --proto-redir =https --max-time 120 -o "$TMPD/x.zip" "$XRAY_BASE/$XRAY_VERSION/$ASSET" \
		|| die "xray download failed"
	GOT=$(sha256sum "$TMPD/x.zip" | awk '{print $1}')
	[ "$GOT" = "$WANT" ] || die "xray sha256 mismatch (fail closed, nothing installed)"
	unzip -o -q "$TMPD/x.zip" xray -d "$TMPD" || die "xray unzip failed"
	chmod 755 "$TMPD/xray"
	mv -f "$TMPD/xray" "$XRAY_BIN.new"
	mv -f "$XRAY_BIN.new" "$XRAY_BIN"
	printf '%s %s\n' "$XRAY_VERSION" "$WANT" > "$MARK"
	say "xray $XRAY_VERSION installed (sha256 verified)"
	XRAY_CHANGED=1
fi

# install_file <tmp> <dest> <mode>: replace when different (keeping .bak);
# prints 1 when the file changed, 0 otherwise.
install_file() {
	if [ -f "$2" ] && cmp -s "$1" "$2"; then
		rm -f "$1"
		echo 0
		return
	fi
	[ -f "$2" ] && cp -p "$2" "$2.bak"
	chmod "$3" "$1"
	mv -f "$1" "$2"
	echo 1
}

# rand_str <n> <alphabet>: n characters of alphabet from /dev/urandom.
rand_str() {
	od -An -tu1 -N"$1" /dev/urandom | awk -v a="$2" '{for (i = 1; i <= NF; i++) printf "%s", substr(a, $i % length(a) + 1, 1)}'
}
# b64url32: 32 random bytes, base64url without padding (43 characters).
b64url32() {
	od -An -tu1 -N32 /dev/urandom | awk 'BEGIN {a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"}
		{for (i = 1; i <= NF; i++) b[n++] = $i}
		END {for (i = 0; i < n; i += 3) {
			v = b[i] * 65536 + (i + 1 < n ? b[i + 1] * 256 : 0) + (i + 2 < n ? b[i + 2] : 0)
			k = i + 2 < n ? 4 : (i + 1 < n ? 3 : 2)
			for (j = 0; j < k; j++) printf "%s", substr(a, int(v / 2 ^ (18 - 6 * j)) % 64 + 1, 1)
		}}'
}

if [ "$PROTO" = vless-reality ]; then
	# ---- 2. keys (created once, kept on later runs) ----
	KEYS="$STATE_DIR/reality.env"
	PRIV="" UUID="" SID=""
	if [ -f "$KEYS" ]; then
		PRIV=$(sed -n 's/^PRIV=//p' "$KEYS")
		UUID=$(sed -n 's/^UUID=//p' "$KEYS")
		SID=$(sed -n 's/^SID=//p' "$KEYS")
	fi
	valid_keys() {
		case "$PRIV" in ''|*[!A-Za-z0-9_-]*) return 1 ;; esac
		case "$SID" in ''|*[!0-9a-f]*) return 1 ;; esac
		[ ${#PRIV} -eq 43 ] && [ ${#SID} -eq 16 ] && printf '%s' "$UUID" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
	}
	if ! valid_keys; then
		PRIV=$("$XRAY_BIN" x25519 | awk -F': *' 'tolower($1) ~ /private/ {print $2; exit}')
		UUID=$("$XRAY_BIN" uuid | tr 'A-F' 'a-f')
		SID=$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')
		valid_keys || die "key generation failed"
		printf 'PRIV=%s\nUUID=%s\nSID=%s\n' "$PRIV" "$UUID" "$SID" > "$KEYS.tmp"
		chmod 600 "$KEYS.tmp"
		mv -f "$KEYS.tmp" "$KEYS"
		say "new reality key pair, uuid and short id created"
	fi
	# public key derived from the private key on every run (never stored apart)
	PUB=$("$XRAY_BIN" x25519 -i "$PRIV" | awk -F': *' 'tolower($1) ~ /public|password/ {print $2; exit}')
	case "$PUB" in ''|*[!A-Za-z0-9_-]*) die "public key derivation failed" ;; esac
	[ ${#PUB} -eq 43 ] || die "public key derivation failed"

	# ---- 3. config ----
	cat > "$CONF.tmp" <<EOF
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "tag": "homenet-reality",
    "listen": "0.0.0.0",
    "port": $PORT,
    "protocol": "vless",
    "settings": {"clients": [{"id": "$UUID", "flow": "xtls-rprx-vision"}], "decryption": "none"},
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {"dest": "$DEST", "serverNames": ["$SNI"], "privateKey": "$PRIV", "shortIds": ["$SID"]}
    }
  }],
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}
EOF
elif [ "$PROTO" = vless-ws-tls ]; then
	# ---- 2w. UUID set (created once, kept; sealed by wstls.ok) ----
	# wstls.env holds the UUID; wstls.ok is its seal (the UUID and the
	# sha256 of wstls.env). An unsealed or mismatched set is never reused:
	# it is replaced (clients must re-import) and that is reported.
	WENV="$STATE_DIR/wstls.env"
	WOK="$STATE_DIR/wstls.ok"
	wstls_seal() { printf 'UUID=%s\nENV=%s' "$UUID" "$(sha256sum < "$WENV" | awk '{print $1}')"; }
	UUID=""
	WHAT="new"
	if [ -f "$WENV" ]; then
		UUID=$(sed -n 's/^UUID=//p' "$WENV")
		if is_uuid "$UUID" && [ -f "$WOK" ] && [ "$(cat "$WOK")" = "$(wstls_seal)" ]; then
			WHAT=""
		else
			WHAT="vless-ws-tls state incomplete or inconsistent: replaced by a new"
		fi
	elif [ -f "$WOK" ]; then
		WHAT="vless-ws-tls state incomplete or inconsistent: replaced by a new"
	fi
	if [ -n "$WHAT" ]; then
		UUID=$("$XRAY_BIN" uuid | tr 'A-F' 'a-f')
		is_uuid "$UUID" || die "uuid generation failed"
		rm -f "$WOK"
		printf 'UUID=%s\n' "$UUID" > "$WENV.tmp"
		chmod 600 "$WENV.tmp"
		mv -f "$WENV.tmp" "$WENV"
		printf '%s\n' "$(wstls_seal)" > "$WOK"
		chmod 600 "$WOK"
		say "$WHAT vless-ws-tls uuid created"
	fi
	# a changed certificate / key pair (operator renewal, B3 ACME) restarts
	# the unit even when the config text is unchanged. wstls.tls records
	# the pair only after the unit was (re)started and owns the port (step
	# 3), so a run that fails in between restarts again on the next run.
	TLSSUM=$(cat "$R$WCERT" "$R$WKEY" | sha256sum | awk '{print $1}')
	TLS_CHANGED=0
	if [ ! -f "$STATE_DIR/wstls.tls" ] || [ "$(cat "$STATE_DIR/wstls.tls")" != "$TLSSUM" ]; then
		TLS_CHANGED=1
	fi
	if [ "$WTRANS" = ws ]; then
		ALPN='"http/1.1"'
		TSET="\"wsSettings\": {\"path\": \"$WPATH\", \"host\": \"$WHOST\"}"
	else
		ALPN='"h2", "http/1.1"'
		TSET="\"xhttpSettings\": {\"path\": \"$WPATH\", \"host\": \"$WHOST\", \"mode\": \"auto\"}"
	fi

	# ---- 3. config ----
	cat > "$CONF.tmp" <<EOF
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "tag": "homenet-wstls",
    "listen": "0.0.0.0",
    "port": $PORT,
    "protocol": "vless",
    "settings": {"clients": [{"id": "$UUID"}], "decryption": "none"},
    "streamSettings": {
      "network": "$WTRANS",
      "security": "tls",
      "tlsSettings": {"serverName": "$WHOST", "alpn": [$ALPN], "certificates": [{"certificateFile": "$WCERT", "keyFile": "$WKEY"}]},
      $TSET
    }
  }],
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}
EOF
else
	# ---- 2. hysteria2 name, certificate and auth (created once, kept) ----
	# One set: hysteria2.env (HOST, AUTH), hy2.crt, hy2.key and the seal
	# hy2.ok = HOST, the pin and the sha256 of the key and of the env file.
	# A set is reused only when it is complete and matches its seal (the pin
	# is re-derived by `xray tls hash` on every run); a missing seal or a
	# mismatch (an interrupted switch, a hand-edited file) never reuses a
	# half-written set: the whole set is replaced and that is reported.
	HY2="$STATE_DIR/hysteria2.env"
	CRT="$STATE_DIR/hy2.crt"
	KEY="$STATE_DIR/hy2.key"
	OK="$STATE_DIR/hy2.ok"
	HOST="" AUTH="" FP=""
	valid_secret() {
		hy2_name "$HOST" || return 1
		case "$AUTH" in ''|*[!A-Za-z0-9_-]*) return 1 ;; esac
		[ ${#AUTH} -eq 43 ] && neutral "$AUTH"
	}
	sha_of() { sha256sum < "$1" | awk '{print $1}'; }
	# hy2_seal <dir>: the seal text of the set in <dir> (HOST and FP set)
	hy2_seal() { printf 'HOST=%s\nFP=%s\nKEY=%s\nENV=%s' "$HOST" "$FP" "$(sha_of "$1/hy2.key")" "$(sha_of "$1/hysteria2.env")"; }
	# hy2_sealed <dir>: loads HOST, AUTH and FP; true only for a complete,
	# valid set that matches its seal
	hy2_sealed() {
		[ -f "$1/hy2.ok" ] && [ -s "$1/hy2.crt" ] && [ -s "$1/hy2.key" ] && [ -f "$1/hysteria2.env" ] || return 1
		HOST=$(sed -n 's/^HOST=//p' "$1/hysteria2.env")
		AUTH=$(sed -n 's/^AUTH=//p' "$1/hysteria2.env")
		valid_secret || return 1
		# pin derived from the certificate: leaf DER SHA-256
		FP=$("$XRAY_BIN" tls hash --cert="$1/hy2.crt" 2>/dev/null | awk '/^Leaf SHA256:/ {print $NF; exit}')
		printf '%s' "$FP" | grep -Eq '^[0-9a-f]{64}$' || return 1
		[ "$(cat "$1/hy2.ok")" = "$(hy2_seal "$1")" ]
	}
	# reuse: a sealed set, when --sni is '' or names that same set; else
	# a new set (named --sni, or a random neutral .internal name)
	if hy2_sealed "$STATE_DIR"; then
		if [ -z "$SNI" ] || [ "$SNI" = "$HOST" ]; then
			WHAT=""
		else
			WHAT="hysteria2 certificate name changed by --sni: replaced by a new"
		fi
	elif [ -e "$OK" ] || [ -e "$CRT" ] || [ -e "$KEY" ] || [ -e "$HY2" ]; then
		WHAT="hysteria2 state incomplete or inconsistent: replaced by a new"
	else
		WHAT="new"
	fi
	if [ -n "$WHAT" ]; then
		n=0
		HOST="" AUTH=""
		until valid_secret; do
			n=$((n + 1))
			[ "$n" -le 8 ] || die "hysteria2 credential generation failed"
			if [ -n "$SNI" ]; then
				HOST=$SNI
			else
				HOST="$(rand_str 1 abcdefghijklmnopqrstuvwxyz)$(rand_str $(($(rand_str 1 01234) + 7)) abcdefghijklmnopqrstuvwxyz0123456789).internal"
			fi
			AUTH=$(b64url32)
		done
		# the new set is built and checked in a staging directory of the
		# same file system (0700, umask 077), then switched: unseal, move
		# the three files, seal last
		rm -rf "$STATE_DIR"/.hy2.*
		STG=$(mktemp -d "$STATE_DIR/.hy2.XXXXXX")
		# CN, SAN and O are the name (never the xray default; a random name
		# never names a real site); --json=false: the key is never printed
		"$XRAY_BIN" tls cert --json=false --domain="$HOST" --name="$HOST" --org="$HOST" --expire=87600h \
			--file="$STG/hy2" >/dev/null 2>&1 || die "certificate generation failed"
		[ -s "$STG/hy2.crt" ] && [ -s "$STG/hy2.key" ] || die "certificate generation failed"
		printf 'HOST=%s\nAUTH=%s\n' "$HOST" "$AUTH" > "$STG/hysteria2.env"
		FP=$("$XRAY_BIN" tls hash --cert="$STG/hy2.crt" 2>/dev/null | awk '/^Leaf SHA256:/ {print $NF; exit}')
		printf '%s' "$FP" | grep -Eq '^[0-9a-f]{64}$' || die "certificate pin derivation failed"
		printf '%s\n' "$(hy2_seal "$STG")" > "$STG/hy2.ok"
		chmod 600 "$STG/hy2.crt" "$STG/hy2.key" "$STG/hysteria2.env" "$STG/hy2.ok"
		hy2_sealed "$STG" || die "hysteria2 state check failed"
		rm -f "$OK"
		mv -f "$STG/hy2.crt" "$CRT"
		mv -f "$STG/hy2.key" "$KEY"
		mv -f "$STG/hysteria2.env" "$HY2"
		mv -f "$STG/hy2.ok" "$OK"
		rmdir "$STG"
		hy2_sealed "$STATE_DIR" || die "hysteria2 state check failed"
		if [ -n "$SNI" ]; then
			say "$WHAT hysteria2 certificate (name from --sni) and auth created"
		else
			say "$WHAT hysteria2 certificate (random neutral name) and auth created"
		fi
	fi
	chmod 600 "$CRT" "$KEY" "$HY2" "$OK"

	# ---- 3. config (default freedom outbound, no extra rules) ----
	cat > "$CONF.tmp" <<EOF
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "tag": "homenet-hy2",
    "listen": "0.0.0.0",
    "port": $PORT,
    "protocol": "hysteria",
    "settings": {"version": 2, "clients": [{"auth": "$AUTH"}]},
    "streamSettings": {
      "network": "hysteria",
      "hysteriaSettings": {"version": 2},
      "security": "tls",
      "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": "/var/lib/homenet-deploy/hy2.crt", "keyFile": "/var/lib/homenet-deploy/hy2.key"}]}
    }
  }],
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}
EOF
fi
CONF_CHANGED=$(install_file "$CONF.tmp" "$CONF" 600)

# ---- 3. unit (one per protocol: both can run side by side) ----
cat > "$UNIT.tmp" <<EOF
[Unit]
Description=HomeNetwork Toolkit $DESC (homenet-xray)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/lib/homenet-xray/xray run -config /etc/homenet-xray/$CONF_NAME
Restart=on-failure
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
UNIT_CHANGED=$(install_file "$UNIT.tmp" "$UNIT" 644)

if [ "$UNIT_CHANGED" = 1 ]; then
	systemctl daemon-reload
fi
systemctl enable "$UNIT_NAME" >/dev/null 2>&1 || die "systemctl enable failed"
if [ "$CONF_CHANGED" = 1 ] || [ "$UNIT_CHANGED" = 1 ] || [ "$XRAY_CHANGED" = 1 ] || [ "${TLS_CHANGED:-0}" = 1 ]; then
	systemctl restart "$UNIT_NAME" || die "service restart failed"
	say "service restarted"
elif ! systemctl is-active --quiet "$UNIT_NAME"; then
	systemctl start "$UNIT_NAME" || die "service start failed"
	say "service started"
else
	say "service unchanged"
fi

# listening: something listens on the port; owned (v1.3 B2): the listener
# belongs to this unit's main process (ss -p users pid == MainPID), so a
# port held by another process (e.g. another protocol's unit) is never
# reported as this node running.
listening() { ss "$SSF" 2>/dev/null | awk -v p=":$PORT" '$4 ~ p"$" {f=1} END {exit !f}'; }
owned() {
	MP=$(systemctl show -p MainPID "$UNIT_NAME" 2>/dev/null | sed -n 's/^MainPID=//p')
	case "$MP" in ''|0|*[!0-9]*) return 1 ;; esac
	ss "${SSF}p" 2>/dev/null | awk -v p=":$PORT" -v id="pid=$MP," '$4 ~ p"$" && index($0, id) {f=1} END {exit !f}'
}
n=0
until listening && owned; do
	n=$((n + 1))
	if [ "$n" -gt 10 ]; then
		listening && die "port $PORT is held by another process, not $UNIT_NAME"
		die "port $PORT not listening"
	fi
	sleep 1
done
say "port $PORT listening"
# v1.3 A3h: a unit that keeps its socket but cannot serve the pair passes
# the ownership check; a bounded TLS handshake must present the installed
# certificate. On failure wstls.tls is not recorded (the next run restarts
# again); the operator's pair is never changed here.
if [ "$PROTO" = vless-ws-tls ]; then
	tls_ok "$PORT" "$WHOST" "$R$WCERT" || die "TLS handshake on 127.0.0.1:$PORT did not complete with the certificate at $WCERT; $UNIT_NAME is left running with the operator's certificate and key (unchanged, not recorded): fix the pair and rerun"
	say "TLS handshake ok"
fi
if [ "$PROTO" = vless-ws-tls ] && [ "$TLS_CHANGED" = 1 ]; then
	printf '%s\n' "$TLSSUM" > "$STATE_DIR/wstls.tls"
	chmod 600 "$STATE_DIR/wstls.tls"
fi

# ---- hysteria2: read-only host firewall report (never changes rules) ----
# ok: no active filter, or an accept rule for udp/<port>; action_required:
# an input drop policy (or active ufw) without one; unknown: no tool or no
# readable ruleset. Provider security groups are not visible from here.
fw_state() {
	if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
		ufw status 2>/dev/null | awk -v p="$PORT" '($1 == p "/udp" || $1 == p) && $2 == "ALLOW" {f=1} END {exit !f}' && echo ok || echo action_required
	elif command -v nft >/dev/null 2>&1 && FWR=$(nft list ruleset 2>/dev/null) && [ -n "$FWR" ]; then
		if printf '%s\n' "$FWR" | grep -q 'hook input.*policy drop'; then
			printf '%s\n' "$FWR" | grep -Eq "udp dport ([{] )?([0-9]+, )*${PORT}[ ,}].*accept" && echo ok || echo action_required
		else
			echo ok
		fi
	elif command -v iptables >/dev/null 2>&1 && FWR=$(iptables -S INPUT 2>/dev/null) && [ -n "$FWR" ]; then
		if printf '%s\n' "$FWR" | grep -Eq '^-P INPUT (DROP|REJECT)|-j (DROP|REJECT)( |$)'; then
			printf '%s\n' "$FWR" | grep -E -- '-p udp' | grep -E -- "--dport $PORT( |\$)" | grep -q -- '-j ACCEPT' && echo ok || echo action_required
		else
			echo ok
		fi
	else
		echo unknown
	fi
}
if [ "$PROTO" = hysteria2 ]; then
	say "firewall: $(fw_state) udp/$PORT"
fi

# ---- 4. client-only export ----
if [ "$PROTO" != vless-ws-tls ]; then
	SERVER=$(ip -4 route get 192.0.2.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')
	case "$SERVER" in ''|*[!0-9.]*) die "cannot determine the server address" ;; esac
fi
# canonical node JSON: keys in byte order, compact (docs/nezha-export.md section 3)
if [ "$PROTO" = vless-reality ]; then
	NODE=$(printf '{"fingerprint":"chrome","flow":"xtls-rprx-vision","name":"%s","port":"%s","protocol":"vless-reality","public_key":"%s","region":"%s","server":"%s","short_id":"%s","sni":"%s","uuid":"%s"}' \
		"$NAME" "$PORT" "$PUB" "$REGION" "$SERVER" "$SID" "$SNI" "$UUID")
elif [ "$PROTO" = vless-ws-tls ]; then
	# server is the CDN / own host the client dials (not this VPS address)
	NODE=$(printf '{"fingerprint":"chrome","host":"%s","name":"%s","path":"%s","port":"%s","protocol":"vless-ws-tls","region":"%s","server":"%s","transport":"%s","uuid":"%s"}' \
		"$WHOST" "$NAME" "$WPATH" "$PORT" "$REGION" "$WHOST" "$WTRANS" "$UUID")
else
	NODE=$(printf '{"fingerprint":"%s","name":"%s","password":"%s","port":"%s","protocol":"hysteria2","region":"%s","server":"%s","sni":"%s"}' \
		"$FP" "$NAME" "$AUTH" "$PORT" "$REGION" "$SERVER" "$HOST")
fi
FRAG="$STATE_DIR/node.$PROTO.json"
if [ ! -f "$FRAG" ] || [ "$(cat "$FRAG")" != "$NODE" ]; then
	printf '%s\n' "$NODE" > "$FRAG.tmp"
	chmod 600 "$FRAG.tmp"
	mv -f "$FRAG.tmp" "$FRAG"
fi
# every deployed protocol's node, in a fixed order
NODES=""
for p in $PROTOS; do
	if [ -f "$STATE_DIR/node.$p.json" ]; then
		NODES="$NODES${NODES:+,}$(cat "$STATE_DIR/node.$p.json")"
	fi
done
NODES="[$NODES]"
SUM=$(printf '%s' "$NODES" | sha256sum | awk '{print $1}')
if [ -f "$EXPORT" ] && grep -q "\"nodes_sha256\":\"$SUM\"" "$EXPORT" && grep -q "\"vps_id\":$VPS_ID," "$EXPORT"; then
	say "export unchanged"
else
	NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
	printf '{"schema":"homenet.node-export","version":1,"vps_id":%s,"generated_at":"%s","nodes":%s,"nodes_sha256":"%s"}\n' \
		"$VPS_ID" "$NOW" "$NODES" "$SUM" > "$EXPORT.tmp"
	chmod 600 "$EXPORT.tmp"
	mv -f "$EXPORT.tmp" "$EXPORT"
	say "export written"
fi
say "done"
