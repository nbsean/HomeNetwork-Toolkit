#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# HomeNetwork Toolkit: own-domain TLS certificate issue / renewal for the
# vless-ws-tls node (v1.3 B3c). Runs on the VPS only, by an operator or by
# homenet-acme-renew.timer; the router never runs it.
#
#   acme-renew.sh issue --host H [--method dns|http] [--dns-provider P] [--days N]
#   acme-renew.sh renew [--host H] [--days N] [--force]
#   acme-renew.sh status
#   acme-renew.sh install-timer
#   acme-renew.sh verify        (the one-shot check after a renewal; v2.3.2)
#
# The ACME client is the operator's own: acme.sh (~/.acme.sh/acme.sh or on
# PATH) or lego (on PATH). This script never downloads, vendors or updates
# one; without a client it exits non-zero and changes nothing. The client
# keeps its ACME account and its account key in its own directory on this
# VPS; this script never reads, copies, exports or prints them.
#
# issue: obtains the certificate for H (DNS-01 through the client's DNS
#   provider P, e.g. dns_cf for acme.sh or cloudflare for lego, credentials
#   in the client's own config or the environment; or HTTP-01 standalone,
#   which needs tcp/80 reachable: opening it is the operator's job, this
#   script never touches the firewall), installs the pair and the daily
#   timer. H follows deploy-node.sh hy2_name exactly (duplicated below).
# renew: idempotent. Asks the client only when both the installed
#   certificate and the client's own copy expire within N days (default
#   30); a fresher client copy is just installed. Never forces the client
#   (CA duplicate-certificate rate limits) unless the operator passes
#   --force; the timer never does.
# The validated pair lives in /etc/homenet-xray/tls. For active managed
# host consumers, arm verification before installing a changed pair. After
# 70 minutes, verify ownership and the served leaf. Restart only a service
# that fails verification. On failure restore the previous pair. Docker
# consumers mount the same directory and manage their own reload.
# State: /etc/homenet-xray/acme-state.json, no secrets: host, method,
#   dns_provider, client, not_after, last_renew, last_result.
# Lock: the cleanup lock of deploy-node.sh ($STATE_DIR/cleanup.lock, same
#   mkdir + pid protocol), so a renewal and a --remove / --uninstall never
#   overlap.
#
# HOMENET_DEPLOY_ROOT prefixes every path (tests run in a temporary root);
# it is empty in production.
set -eu
umask 077

R="${HOMENET_DEPLOY_ROOT:-}"
STATE_DIR="$R/var/lib/homenet-deploy"
CONF_DIR="$R/etc/homenet-xray"
TLS_DIR="$CONF_DIR/tls"
ACME_STATE="$CONF_DIR/acme-state.json"
SELF_INST="$STATE_DIR/acme-renew-v4.sh"
UNIT_DIR="$R/etc/systemd/system"
SVC="homenet-acme-renew.service"
TMR="homenet-acme-renew.timer"
VSVC="homenet-acme-verify.service"   # v2.3.2: one-shot check after a renewal
VTMR="homenet-acme-verify.timer"
VERIFY_MINUTES=70                   # Xray re-reads certificate files every hour
VERIFY_AFTER="${VERIFY_MINUTES}min"
LOCK="$STATE_DIR/cleanup.lock"
LOCK_HELD=""
SSF="-Hltn"
NEW_CRT="" NEW_KEY=""

say() { printf 'homenet-acme: %s\n' "$1"; }
die() { printf 'homenet-acme: ERROR %s\n' "$1" >&2; exit 1; }

is_num() { case "$1" in ''|*[!0-9]*|0*) return 1 ;; esac; [ ${#1} -le 10 ]; }
# neutral and hy2_name: duplicated exactly from vps/deploy-node.sh (the
# --host rule of vless-ws-tls), so the two scripts accept the same names.
# shellcheck disable=SC2018,SC2019 # ASCII-only on purpose
neutral() { case "$(printf '%s' "$1" | tr 'A-Z' 'a-z')" in *acme*|*cert*|*priv*|*key*|*fullchain*|*begin*) return 1 ;; esac; }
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
# dns_provider <s>: a client DNS plugin name (acme.sh dns_cf, lego
# cloudflare): [a-z0-9_], 1-40 bytes. Credentials are never arguments.
dns_provider() {
	case "$1" in ''|*[!abcdefghijklmnopqrstuvwxyz0123456789_]*) return 1 ;; esac
	[ ${#1} -le 40 ]
}

# ---- lock: the deploy-node.sh cleanup lock, same protocol ----
# A lock directory holding its owner's pid; a lock without a valid pid is
# held (refused); a dead pid is stale and stolen atomically by rename(2).
acquire_lock() {
	mkdir -p "$STATE_DIR"
	chmod 700 "$STATE_DIR"
	if ! mkdir "$LOCK" 2>/dev/null; then
		pid=$(cat "$LOCK/pid" 2>/dev/null || true)
		case "$pid" in
			''|*[!0-9]*) die "lock $LOCK has no valid pid: if no cleanup or renewal is running, remove it by hand; nothing changed" ;;
		esac
		if kill -0 "$pid" 2>/dev/null; then
			die "a cleanup or renewal is already running (pid $pid); nothing changed"
		fi
		STALE="$LOCK.stale.$$"
		rm -rf "$STALE"
		mv "$LOCK" "$STALE" 2>/dev/null || die "a cleanup or renewal is already running; nothing changed"
		spid=$(cat "$STALE/pid" 2>/dev/null || true)
		if [ "$spid" != "$pid" ]; then
			if mkdir "$LOCK" 2>/dev/null; then
				mv -f "$STALE/pid" "$LOCK/pid" 2>/dev/null || true
			fi
			rm -rf "$STALE"
			die "a cleanup or renewal is already running; nothing changed"
		fi
		rm -rf "$STALE"
		mkdir "$LOCK" 2>/dev/null || die "a cleanup or renewal is already running; nothing changed"
	fi
	(set -C; printf '%s\n' "$$" > "$LOCK/pid") 2>/dev/null || die "lock taken by another process; nothing changed"
	[ "$(cat "$LOCK/pid" 2>/dev/null || true)" = "$$" ] || die "lock lost to another process; nothing changed"
	LOCK_HELD=1
}
release_lock() {
	if [ -n "$LOCK_HELD" ]; then
		if [ "$(cat "$LOCK/pid" 2>/dev/null || true)" = "$$" ]; then
			rm -rf "$LOCK" 2>/dev/null || true
		fi
		LOCK_HELD=""
	fi
}
on_exit() {
	[ -z "$NEW_CRT" ] || rm -f "$NEW_CRT" "$NEW_KEY"
	release_lock
}
trap on_exit EXIT
# systemd stops a run past TimeoutStartSec with SIGTERM (then SIGKILL):
# exit through on_exit so the lock is released; after a SIGKILL the lock
# keeps a dead pid and the next run steals it (acquire_lock above).
trap 'exit 143' TERM
trap 'exit 130' INT
trap 'exit 129' HUP

# ---- the operator's ACME client ----
detect_client() {
	CLIENT="" CLIENT_BIN="" ACME_HOME="" LEGO_DIR=""
	h=${HOME:-/root}
	if [ -x "$h/.acme.sh/acme.sh" ]; then
		CLIENT=acme.sh CLIENT_BIN="$h/.acme.sh/acme.sh" ACME_HOME="$h/.acme.sh"
	elif p=$(command -v acme.sh 2>/dev/null) && [ -n "$p" ]; then
		CLIENT=acme.sh CLIENT_BIN=$p ACME_HOME="${LE_CONFIG_HOME:-$h/.acme.sh}"
	elif p=$(command -v lego 2>/dev/null) && [ -n "$p" ]; then
		CLIENT=lego CLIENT_BIN=$p LEGO_DIR="${LEGO_PATH:-$h/.lego}"
	fi
}
need_client() {
	[ -n "$CLIENT" ] || die "no ACME client found. Install one yourself, then rerun: acme.sh (https://github.com/acmesh-official/acme.sh, ~/.acme.sh/acme.sh or on PATH) or lego (https://go-acme.github.io/lego/, on PATH). This script never downloads a client; nothing changed"
}
need_tools() {
	# openssl: the certificate / key pair check and the TLS handshake check;
	# timeout: bounds that handshake. Neither is ever skipped.
	for t in openssl timeout cmp sed date systemctl ss awk grep sha256sum; do
		command -v "$t" >/dev/null 2>&1 || die "required tool missing: $t (need openssl and timeout for the pair and TLS handshake checks); nothing changed"
	done
}
# client_get issue|renew: the client's own command; its output goes to
# stderr unchanged (it never carries the ACME account key).
client_get() {
	act=$1
	rc=0
	if [ "$CLIENT" = acme.sh ]; then
		if [ "$act" = issue ]; then
			if [ "$METHOD" = dns ]; then
				"$CLIENT_BIN" --issue -d "$HOST" --dns "$DNSP" >&2 || rc=$?
			else
				"$CLIENT_BIN" --issue -d "$HOST" --standalone >&2 || rc=$?
			fi
			# acme.sh: 2 = the certificate exists and is not due yet
			[ "$rc" = 0 ] || [ "$rc" = 2 ]
			return
		fi
		# renew: --force only on the operator's explicit `renew --force`; the
		# timer never forces, so a not-due certificate is never re-issued
		# (CA duplicate-certificate rate limits)
		FF=""
		if [ "$FORCE" = 1 ]; then FF="--force"; fi
		if [ -d "$ACME_HOME/${HOST}_ecc" ]; then
			# shellcheck disable=SC2086 # FF is empty or one fixed word
			"$CLIENT_BIN" --renew -d "$HOST" $FF --ecc >&2 || rc=$?
		else
			# shellcheck disable=SC2086
			"$CLIENT_BIN" --renew -d "$HOST" $FF >&2 || rc=$?
		fi
		# acme.sh: 2 = skipped, not due by its own schedule (apply then
		# installs its current copy if that differs)
		[ "$rc" = 0 ] || [ "$rc" = 2 ]
		return
	fi
	if [ "$METHOD" = dns ]; then CH="--dns $DNSP"; else CH="--http"; fi
	if [ "$act" = issue ] || [ "$FORCE" = 1 ]; then
		# lego has no forced renew: `run` obtains a new certificate
		# shellcheck disable=SC2086 # CH is two validated words or one
		"$CLIENT_BIN" --path "$LEGO_DIR" --accept-tos --domains "$HOST" $CH run >&2 || rc=$?
	else
		# lego renews only within --days of expiry, else exits 0 unchanged
		# shellcheck disable=SC2086
		"$CLIENT_BIN" --path "$LEGO_DIR" --accept-tos --domains "$HOST" $CH renew --days "$DAYS" >&2 || rc=$?
	fi
	return "$rc"
}
# client_files: where the client keeps the issued pair.
client_files() {
	if [ "$CLIENT" = acme.sh ]; then
		d="$ACME_HOME/${HOST}_ecc"
		[ -d "$d" ] || d="$ACME_HOME/$HOST"
		SRC_CRT="$d/fullchain.cer" SRC_KEY="$d/$HOST.key"
	else
		SRC_CRT="$LEGO_DIR/certificates/$HOST.crt" SRC_KEY="$LEGO_DIR/certificates/$HOST.key"
	fi
}

is_cert() { [ -s "$1" ] && grep -q '^-----BEGIN CERTIFICATE-----' "$1" && openssl x509 -noout -in "$1" >/dev/null 2>&1; }
is_pkey() { [ -s "$1" ] && grep -q '^-----BEGIN [A-Z ]*PRIVATE KEY-----' "$1"; }
# pair_ok CRT KEY: the certificate's public key is the key's (never printed).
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
# heal_pair (B3c review P2): a SIGTERM between apply's two renames leaves
# the new key beside the old certificate; the previous pair is still in
# .prev, so put it back (the running unit still serves it). Returns 1 when
# the installed pair stays mismatched: renew then treats it as due.
# Only existing per-host Docker views are updated. Use hard links on the
# same filesystem; never fall back to mounting the common key directory.
sync_scope() (
    d="$TLS_DIR-scoped/$HOST"
    [ ! -L "$TLS_DIR-scoped" ] && [ ! -L "$d" ] || exit 1
    [ -e "$d" ] || exit 0
    [ -d "$d" ] && [ ! -L "$TLS_DIR" ] || exit 1
    side=a
    current=$(readlink "$d/current" 2>/dev/null || :)
    case "$current" in
        a|b)
            [ ! -L "$d/$current" ] || exit 1
            [ "$current" != a ] || side=b
            if [ ! -L "$TLS_DIR/$HOST.crt" ] && [ ! -L "$TLS_DIR/$HOST.key" ] &&
               [ ! -L "$d/$current/tls.crt" ] && [ ! -L "$d/$current/tls.key" ] &&
               [ "$TLS_DIR/$HOST.crt" -ef "$d/$current/tls.crt" ] &&
               [ "$TLS_DIR/$HOST.key" -ef "$d/$current/tls.key" ]; then
                exit 0
            fi ;;
        "") [ ! -e "$d/current" ] || exit 1 ;;
        *) exit 1 ;;
    esac
    [ ! -L "$d/$side" ] || exit 1
    mkdir -p -m 700 "$d/$side" || exit 1
    for ext in key crt; do
        src="$TLS_DIR/$HOST.$ext"
        [ -f "$src" ] && [ ! -L "$src" ] || exit 1
        [ ! -L "$d/$side/tls.$ext" ] || exit 1
        [ "$src" -ef "$d/$side/tls.$ext" ] || ln -fT "$src" "$d/$side/tls.$ext" || exit 1
    done
    pair_ok "$d/$side/tls.crt" "$d/$side/tls.key" || exit 1
    ln -sfT "$side" "$d/.next" && mv -fT "$d/.next" "$d/current"
)

heal_pair() {
	K="$TLS_DIR/$HOST.key" PC="$TLS_DIR/.$HOST.crt.prev" PK="$TLS_DIR/.$HOST.key.prev"
	{ [ -f "$DST_CRT" ] && [ -f "$K" ]; } || return 0
	if pair_ok "$DST_CRT" "$K"; then
		sync_scope || die "certificate scope update failed"
		return 0
	fi
	{ [ -f "$PC" ] && [ -f "$PK" ] && pair_ok "$PC" "$PK"; } || return 1
	restore_pair
	write_state rolled_back
	rm -f "$PENDING" "$PREV_CRT" "$PREV_KEY"
	say "installed certificate and key did not match (interrupted install): previous pair restored"
}
# chain_sha: sha256 of the DER of each installed certificate, leaf first
chain_sha() {
	d=$(mktemp -d 2>/dev/null) || return 0
	awk -v d="$d" '/^-----BEGIN CERTIFICATE-----/{n++} n{print > (d "/" n ".pem")}' "$DST_CRT" 2>/dev/null || true
	out="" i=1
	while [ -f "$d/$i.pem" ]; do
		if openssl x509 -in "$d/$i.pem" -outform DER -out "$d/$i.der" 2>/dev/null; then
			out="${out:+$out,}$(sha256sum < "$d/$i.der" | awk '{print $1}')"
		fi
		i=$((i + 1))
	done
	rm -rf "$d"
	printf '%s' "$out"
}
# renew_result: the one machine-read line of renew (router-triggered renew,
# v1.3 B3b, parsed by internal/nezha/renew.go); no secret material.
renew_result() {
	verification=${HANDSHAKE:-unknown}
	if [ -f "$PENDING" ]; then verification=pending; fi
	if [ "${result:-}" = rolled_back ]; then verification=rolled_back; fi
	say "renew_result: $1 host=$HOST not_after=$(not_after) chain_sha256=$(chain_sha) verification=$verification"
	say "done"
}
not_after() {
	raw=$(openssl x509 -noout -enddate -in "$DST_CRT" 2>/dev/null | sed -n 's/^notAfter=//p')
	iso=$(date -u -d "$raw" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || true)
	case "$iso" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z) printf '%s' "$iso" ;; esac
}

# ---- state (no secrets) ----
write_state() {
	now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
	na=$(not_after)
	mkdir -p "$CONF_DIR"
	printf '{"host":"%s","method":"%s","dns_provider":"%s","client":"%s","not_after":"%s","last_renew":"%s","last_result":"%s"}\n' \
		"$HOST" "$METHOD" "$DNSP" "$CLIENT" "$na" "$now" "$1" > "$ACME_STATE.tmp"
	chmod 600 "$ACME_STATE.tmp"
	mv -f "$ACME_STATE.tmp" "$ACME_STATE"
}
st() { sed -n "s/.*\"$1\":\"\\([^\"]*\\)\".*/\\1/p" "$ACME_STATE" 2>/dev/null | head -n 1; }
# read_state: the issued host and how; every value re-validated.
read_state() {
	[ -f "$ACME_STATE" ] || return 1
	S_HOST=$(st host) S_METHOD=$(st method) S_DNSP=$(st dns_provider) S_CLIENT=$(st client)
	hy2_name "$S_HOST" || die "acme-state.json host is not valid; nothing changed"
	case "$S_METHOD" in
		dns) dns_provider "$S_DNSP" || die "acme-state.json dns_provider is not valid; nothing changed" ;;
		http) [ -z "$S_DNSP" ] || die "acme-state.json dns_provider is not valid; nothing changed" ;;
		*) die "acme-state.json method is not valid; nothing changed" ;;
	esac
	case "$S_CLIENT" in acme.sh|lego) ;; *) die "acme-state.json client is not valid; nothing changed" ;; esac
}

# Select only registered native nodes using this certificate. Hold the same
# lock as node-manager throughout installation or verification.
load_consumers() {
	CONSUMERS="" PENDING="$STATE_DIR/verify-$HOST"
	[ ! -e "$UNIT_DIR/homenet-xray-wstls.service" ] || die "migrate the old one-click node with v3.0.3 before renewing"
	[ -e "$R/etc/homenet-nodes/nodes.json" ] || return 0
	exec 9<"$STATE_DIR/nodes.lock"
	flock -s -w 5 9 || die "node management is busy; retry renewal later"
	registered=$(python3 - "${R:-/}" "$HOST" 2>/dev/null <<'PY'
import json
import re
import sys
from pathlib import Path

root, host = Path(sys.argv[1]), sys.argv[2]
state = json.loads((root / "etc/homenet-nodes/nodes.json").read_bytes())
for node in state["nodes"]:
    if node.get("runtime") != "host" or node.get("cert") != "own" or node.get("cert_host") != host:
        continue
    name, port = node["name"], node["port"]
    if not re.fullmatch(r"[a-z0-9_]{1,24}", name) or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid managed listener")
    if node["proto"] not in ("vless-ws-tls", "anytls"):
        raise ValueError("unsupported managed TLS listener")
    unit = "homenet-node-" + name + ".service"
    conf = "/etc/homenet-nodes/" + name + "/config.json"
    unitpath = root / "etc/systemd/system" / unit
    if unitpath.is_symlink() or not any(line.startswith("ExecStart=/usr/local/lib/homenet-nodes/") and line.endswith(" run -c " + conf) for line in unitpath.read_text().splitlines()):
        raise ValueError("unrecognized managed service")
    print(unit, port)
PY
	) || die "cannot verify managed certificate consumers; nothing changed"
	while read -r unit port; do
		[ -n "$unit" ] || continue
		if systemctl is-active --quiet "$unit"; then
			CONSUMERS="${CONSUMERS}${unit}:$port "
		else
			rc=$?
			[ "$rc" = 3 ] || die "cannot determine managed service state"
		fi
	done <<EOF
$registered
EOF
}
listening() { ss "$SSF" 2>/dev/null | awk -v p=":$PORT" '$4 ~ p"$" {f=1} END {exit !f}'; }
owned() {
	MP=$(systemctl show -p MainPID "$WS_UNIT" 2>/dev/null | sed -n 's/^MainPID=//p')
	case "$MP" in ''|0|*[!0-9]*) return 1 ;; esac
	ss "${SSF}p" 2>/dev/null | awk -v p=":$PORT" -v id="pid=$MP," '$4 ~ p"$" && index($0, id) {f=1} END {exit !f}'
}
# tls_ok PORT HOST CRT: a real TLS handshake with 127.0.0.1:PORT (SNI
# HOST), bounded by timeout 5, completes and presents the installed leaf:
# sha256 of the DER of the peer certificate == that of CRT's first
# certificate. CA trust is not checked (the CA may be self-signed or the
# operator's own).
tls_ok() {
	# Have OpenSSL compute each DER fingerprint directly. Hashing a failed
	# conversion via a pipeline could compare two hashes of empty input.
	tl_want=$(openssl x509 -in "$3" -noout -fingerprint -sha256 2>/dev/null) || return 1
	tl_out=$(timeout 5 openssl s_client -connect "127.0.0.1:$1" -servername "$2" </dev/null 2>/dev/null) || return 1
	tl_got=$(printf '%s\n' "$tl_out" | openssl x509 -noout -fingerprint -sha256 2>/dev/null) || return 1
	[ -n "$tl_want" ] && [ "$tl_want" = "$tl_got" ]
}
# restart_verify: restart, the listener-ownership check, then (v1.3 A3h)
# the TLS handshake check: a unit that keeps its socket but cannot serve
# the installed pair no longer passes.
restart_verify() {
	systemctl restart "$WS_UNIT" || return 1
	n=0
	until listening && owned; do
		n=$((n + 1))
		[ "$n" -gt 10 ] && return 1
		sleep 1
	done
	if ! tls_ok "$PORT" "$HOST" "$DST_CRT"; then
		say "TLS handshake on 127.0.0.1:$PORT did not complete with the installed certificate"
		return 1
	fi
	return 0
}

# Persist only a deadline, a public certificate digest and the result.
# Keep it outside the key mount. Record it before the first pair rename.
mark_verify() {
	digest=$(sha256sum < "$1") || die "cannot identify certificate"
	due=$(($(date +%s) + VERIFY_MINUTES * 60))
	printf '%s %s %s\n' "$due" "${digest%% *}" "$2" > "$PENDING.tmp" || die "cannot record verification"
	mv -f "$PENDING.tmp" "$PENDING"
}

# A rollback can itself be interrupted. Journal the OLD leaf digest and
# install private copies. Never consume one half of the only backup.
restore_pair() {
	DST_CRT="$TLS_DIR/$HOST.crt" DST_KEY="$TLS_DIR/$HOST.key"
	PREV_CRT="$TLS_DIR/.$HOST.crt.prev" PREV_KEY="$TLS_DIR/.$HOST.key.prev"
	pair_ok "$PREV_CRT" "$PREV_KEY" || die "previous certificate pair not verified"
	if [ "$#" -eq 0 ]; then
		mark_verify "$PREV_CRT" restoring || die "cannot record certificate rollback"
	else
		digest=$(sha256sum < "$PREV_CRT") || die "cannot identify rollback certificate"
		[ "${digest%% *}" = "$1" ] || die "rollback certificate changed"
	fi
	NEW_CRT="$PREV_CRT.tmp" NEW_KEY="$PREV_KEY.tmp"
	cp -p "$PREV_KEY" "$NEW_KEY" && cp -p "$PREV_CRT" "$NEW_CRT" &&
		pair_ok "$NEW_CRT" "$NEW_KEY" || die "cannot stage rollback pair"
	mv -f "$NEW_KEY" "$DST_KEY" || die "cannot restore private key"
	mv -f "$NEW_CRT" "$DST_CRT" || die "cannot restore certificate"
	NEW_CRT="" NEW_KEY=""
	pair_ok "$DST_CRT" "$DST_KEY" && sync_scope || die "certificate scope rollback failed"
}

# schedule_verify: (re)arm the one-shot check $VERIFY_AFTER from now. The
# units are rewritten each time (idempotent); a pending check is replaced.
schedule_verify() {
	mkdir -p "$UNIT_DIR"
	for u in "$VSVC" "$VTMR"; do
		unit_text "$u" > "$UNIT_DIR/$u.tmp"
		chmod 644 "$UNIT_DIR/$u.tmp"
		mv -f "$UNIT_DIR/$u.tmp" "$UNIT_DIR/$u"
	done
	systemctl daemon-reload || die "systemctl daemon-reload failed"
	systemctl restart "$VTMR" || die "systemctl restart $VTMR failed"
}
# verify (v2.3.2): the one-shot check after a renewal without restart.
# served new pair -> done (previous pair deleted); otherwise restart and
# check; failing that, the previous pair is restored and the unit restarted.
verify_renewal() {
	DST_CRT="$TLS_DIR/$HOST.crt" DST_KEY="$TLS_DIR/$HOST.key"
	PREV_CRT="$TLS_DIR/.$HOST.crt.prev" PREV_KEY="$TLS_DIR/.$HOST.key.prev"
	# A live process may still be serving a valid pair from memory even
	# though its on-disk key changed. Never restart on an unusable pair
	# or discard the rollback copy until the disk pair has been checked.
	failed="" checked=0 broken=0
	if ! pair_ok "$DST_CRT" "$DST_KEY"; then
		broken=1
		say "verify: installed key and certificate do not match; checking rollback"
	fi
	for target in $CONSUMERS; do
		WS_UNIT=${target%:*} PORT=${target##*:}
		if [ "$broken" = 1 ]; then
			failed="$failed $target"
			continue
		fi
		if owned && tls_ok "$PORT" "$HOST" "$DST_CRT"; then
			checked=1
			say "verify: $WS_UNIT serves the new certificate (no restart was needed)"
			continue
		fi
		if systemctl is-active --quiet "$WS_UNIT"; then :; else
			[ "$?" = 3 ] || die "cannot determine managed service state"
			say "verify: $WS_UNIT stopped; left stopped"
			continue
		fi
		say "verify: $WS_UNIT did not pass the TLS check; restarting it"
		if restart_verify; then
			checked=1
			say "verify: $WS_UNIT restarted, port $PORT owned, new certificate served"
		else
			failed="$failed $target"
		fi
	done
	if [ "$broken" = 0 ] && [ -z "$failed" ]; then
		if [ "$checked" = 1 ]; then HANDSHAKE=verified; fi
		rm -f "$PREV_CRT" "$PREV_KEY" "$PENDING"
		return 0
	fi
	if [ ! -f "$PREV_CRT" ] || [ ! -f "$PREV_KEY" ] || ! pair_ok "$PREV_CRT" "$PREV_KEY"; then
		die "verification failed; no verified previous certificate pair is available"
	fi
	if [ "${result:-}" = rolled_back ]; then
		die "restored certificate still awaiting a successful handshake"
	fi
	restore_pair
	unconfirmed=0
	for target in $failed; do
		WS_UNIT=${target%:*} PORT=${target##*:}
		# A failed restart may leave a unit failed. An operator may instead
		# have stopped it while we checked other consumers. Respect that stop.
		state=$(systemctl show -p ActiveState --value "$WS_UNIT") || state=unknown
		case "$state" in
			active|failed) ;;
			*) say "previous certificate restored; $WS_UNIT is $state, left untouched"; continue ;;
		esac
		if owned && tls_ok "$PORT" "$HOST" "$DST_CRT"; then
			say "previous certificate restored, $WS_UNIT running"
		elif restart_verify; then
			say "previous certificate restored, $WS_UNIT running"
		else
			unconfirmed=1
			say "previous certificate restored, but $WS_UNIT still does not own port $PORT or fails the TLS handshake check"
		fi
	done
	write_state rolled_back
	# Other consumers may still serve the newer leaf from memory. Give
	# them their normal hot-reload window before checking the restored pair.
	if [ "$checked" = 1 ] || [ "$unconfirmed" = 1 ]; then
		mark_verify "$DST_CRT" rolled_back
		schedule_verify
	else
		rm -f "$PENDING" "$PREV_CRT" "$PREV_KEY"
	fi
	[ "$broken" = 0 ] || die "installed pair did not match; previous pair restored"
	die "managed service failed its TLS check; previous pair restored"
}

# Both paths already hold the renewal and node inventory locks. A reboot
# may discard the timer, and a busy manager may have blocked the one shot.
# Re-arm only for the remaining delay. The daily run must never slide it.
resume_verify() {
	[ -f "$PENDING" ] || return 0
	read -r due expected result < "$PENDING" || die "cannot read pending verification"
	if ! is_num "$due" || [ "${#expected}" != 64 ]; then die "invalid pending verification"; fi
	case "$expected" in *[!0-9a-f]*) die "invalid verification digest" ;; esac
	case "$result" in
		restoring)
			restore_pair "$expected"
			write_state rolled_back
			result=rolled_back
			verify_renewal
			if [ "$MODE" = renew ]; then
				renew_result unchanged
				exit 0
			fi
			return 0 ;;
		issued|renewed|rolled_back) ;;
		*) die "invalid pending result" ;;
	esac
	DST_CRT="$TLS_DIR/$HOST.crt"
	if pair_ok "$DST_CRT" "$TLS_DIR/$HOST.key"; then
		digest=$(sha256sum < "$DST_CRT") || die "cannot identify installed certificate"
		if [ "${digest%% *}" != "$expected" ]; then
			# Killed before replacing either file, or replaced externally.
			# Do not restart a service for a superseded installation.
			rm -f "$PENDING"
			say "previous verification superseded"
			return 0
		fi
		sync_scope || die "certificate scope recovery required"
		if [ "$(st last_result)" != "$result" ] || [ "$(st not_after)" != "$(not_after)" ]; then
			write_state "$result"
		fi
		if [ "$MODE" = renew ]; then
			left=$((due - $(date +%s)))
			if [ "$left" -gt 0 ]; then
				[ "$left" -le $((VERIFY_MINUTES * 60)) ] || die "check system time before verifying"
				VERIFY_AFTER="${left}s"
				schedule_verify
				say "TLS verification pending; not renewed"
				renew_result unchanged
				exit 0
			fi
		fi
	fi
	verify_renewal
	if [ "$MODE" = renew ]; then
		renew_result unchanged
		exit 0
	fi
}

# ---- install the pair; restart and verify; restore on failure ----
apply() {
	result=$1
	DST_CRT="$TLS_DIR/$HOST.crt" DST_KEY="$TLS_DIR/$HOST.key"
	client_files
	if ! { is_cert "$SRC_CRT" && is_pkey "$SRC_KEY"; }; then
		[ "$result" = issued ] || write_state client_failed
		die "the ACME client left no usable certificate / key pair for $HOST; nothing installed"
	fi
	# v1.3 A3h: a certificate whose public key is not the key's would be
	# installed and served as a broken TLS listener: refuse it before any
	# file, restart or state change
	if enc_key "$SRC_KEY"; then
		die "the ACME client's private key for $HOST is passphrase-protected; nothing installed, nothing changed"
	fi
	if ! pair_ok "$SRC_CRT" "$SRC_KEY"; then
		die "the ACME client's certificate for $HOST does not match its private key; nothing installed, nothing changed"
	fi
	mkdir -p "$TLS_DIR"
	PREV_CRT="$TLS_DIR/.$HOST.crt.prev" PREV_KEY="$TLS_DIR/.$HOST.key.prev"
	NEW_CRT="$TLS_DIR/.$HOST.crt.new" NEW_KEY="$TLS_DIR/.$HOST.key.new"
	cp "$SRC_CRT" "$NEW_CRT"
	cp "$SRC_KEY" "$NEW_KEY"
	if [ -f "$DST_CRT" ] && [ -f "$DST_KEY" ] && cmp -s "$NEW_CRT" "$DST_CRT" && cmp -s "$NEW_KEY" "$DST_KEY"; then
		rm -f "$NEW_CRT" "$NEW_KEY"
		[ "$result" = issued ] || result=unchanged
		write_state "$result"
		sync_scope || die "certificate scope update failed"
		say "certificate for $HOST unchanged: no restart"
		return 0
	fi
	if [ -f "$DST_CRT" ] && [ -f "$DST_KEY" ] && [ ! -f "$PREV_CRT" ] && [ ! -f "$PREV_KEY" ]; then
		cp -p "$DST_CRT" "$PREV_CRT"
		cp -p "$DST_KEY" "$PREV_KEY"
	fi
	if [ -n "$CONSUMERS" ]; then
		install_verifier
		schedule_verify
		mark_verify "$NEW_CRT" "$result"
	fi
	chmod 644 "$NEW_CRT"
	chmod 600 "$NEW_KEY"
	mv -f "$NEW_KEY" "$DST_KEY"
	mv -f "$NEW_CRT" "$DST_CRT"
	if ! sync_scope; then
		if [ -f "$PREV_CRT" ] && [ -f "$PREV_KEY" ] && pair_ok "$PREV_CRT" "$PREV_KEY"; then
			restore_pair
			write_state rolled_back
			rm -f "$PENDING" "$PREV_CRT" "$PREV_KEY"
		fi
		die "certificate scope update failed"
	fi
	NEW_CRT="" NEW_KEY=""
	say "certificate for $HOST installed at /etc/homenet-xray/tls/$HOST.crt"
	if [ -n "$CONSUMERS" ]; then
		say "managed services not restarted: TLS verification scheduled ($VTMR, in $VERIFY_AFTER)"
		report_docker_nodes
		write_state "$result"
		return 0
	fi
	report_docker_nodes
	rm -f "$PREV_CRT" "$PREV_KEY"
	write_state "$result"
}

# v2.3.2: Docker nodes of node-manager.sh read this pair in place (bind mount of
# the per-host TLS directory, label homenet.cert=<host>) and are NOT restarted: Xray
# reloads its certificate files every hour, sing-box as soon as they are replaced
# (both verified live on 2026-12-07), and the old certificate is still valid for
# about 30 days at renewal time. A restart would cut every connection of the node.
report_docker_nodes() {
	command -v docker >/dev/null 2>&1 || return 0
	n=$(docker ps -q --filter "label=homenet.cert=$HOST" 2>/dev/null | wc -l)
	[ "$n" -gt 0 ] || return 0
	say "$n Docker node(s) use this certificate; they load it without a restart (sing-box at once, Xray within an hour)"
}

# ---- systemd timer ----
unit_text() {
	if [ "$1" = "$VSVC" ]; then
		cat <<'EOF'
[Unit]
Description=HomeNetwork Toolkit check after a certificate renewal (vless-ws-tls)

[Service]
Type=oneshot
TimeoutStartSec=5min
ExecStart=/bin/sh /var/lib/homenet-deploy/acme-renew-v4.sh verify
EOF
		return 0
	fi
	if [ "$1" = "$VTMR" ]; then
		cat <<EOF
[Unit]
Description=One-shot HomeNetwork Toolkit check after a certificate renewal

[Timer]
OnActiveSec=$VERIFY_AFTER
AccuracySec=1min
Unit=$VSVC
EOF
		return 0
	fi
	if [ "$1" = "$SVC" ]; then
		cat <<'EOF'
[Unit]
Description=HomeNetwork Toolkit own-domain certificate renewal (vless-ws-tls)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
TimeoutStartSec=30min
Environment=HOME=/root
EnvironmentFile=-/etc/homenet-xray/acme.env
ExecStart=/bin/sh /var/lib/homenet-deploy/acme-renew-v4.sh renew
EOF
	else
		cat <<'EOF'
[Unit]
Description=Daily HomeNetwork Toolkit certificate renewal check

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
	fi
}
# install_timer: idempotent; files are rewritten only when they differ.
# need_self: the timer runs a copy of this file, so it must be run from a
# readable regular file (not `curl ... | sh` or `sh -s`); checked before
# anything changes.
need_self() {
	if [ -f "$0" ] && [ -r "$0" ] && [ -s "$0" ] && head -n 1 "$0" | grep -q '^#!/bin/sh'; then
		return 0
	fi
	die "run this script from a file path (e.g. sh /root/acme-renew.sh $MODE ...), not from a pipe or stdin: the timer needs a copy of it; nothing changed"
}
install_verifier() {
	need_self
	if ! cmp -s "$0" "$SELF_INST"; then
		cp "$0" "$SELF_INST.tmp"
		chmod 700 "$SELF_INST.tmp"
		mv -f "$SELF_INST.tmp" "$SELF_INST"
		CHANGED=1
	fi
}
install_timer() {
	CHANGED=0
	install_verifier
	mkdir -p "$UNIT_DIR"
	for u in "$SVC" "$TMR"; do
		unit_text "$u" > "$UNIT_DIR/$u.tmp"
		if cmp -s "$UNIT_DIR/$u.tmp" "$UNIT_DIR/$u"; then
			rm -f "$UNIT_DIR/$u.tmp"
		else
			chmod 644 "$UNIT_DIR/$u.tmp"
			mv -f "$UNIT_DIR/$u.tmp" "$UNIT_DIR/$u"
			CHANGED=1
		fi
	done
	if [ "$CHANGED" = 1 ]; then
		systemctl daemon-reload || die "systemctl daemon-reload failed"
		systemctl enable --now "$TMR" >/dev/null 2>&1 || die "systemctl enable --now $TMR failed"
		say "renewal timer installed ($TMR, daily)"
	elif ! systemctl is-enabled --quiet "$TMR" 2>/dev/null; then
		systemctl enable --now "$TMR" >/dev/null 2>&1 || die "systemctl enable --now $TMR failed"
		say "renewal timer enabled ($TMR, daily)"
	else
		say "renewal timer unchanged"
	fi
}

# ---- modes ----
MODE=${1:-}
if [ $# -gt 0 ]; then shift; fi
ARG_HOST="" METHOD="" DNSP="" DAYS=30 HAVE_HOST=0 HAVE_METHOD=0 HAVE_DNSP=0 HAVE_DAYS=0 FORCE=0
case "$MODE" in
	issue|renew|status|install-timer|verify) ;;
	*) die "usage: acme-renew.sh issue --host H [--method dns|http] [--dns-provider P] [--days N] | renew [--host H] [--days N] [--force] | status | install-timer | verify" ;;
esac
while [ $# -gt 0 ]; do
	case "$MODE:$1" in
		renew:--force)
			# operator only: renew now even when not due (the timer never
			# passes it; CAs rate-limit duplicate certificates)
			[ "$FORCE" = 0 ] || die "duplicate --force"
			FORCE=1
			shift ;;
		issue:--host|renew:--host)
			[ $# -ge 2 ] || die "missing value for --host"
			[ "$HAVE_HOST" = 0 ] || die "duplicate --host"
			ARG_HOST=$2 HAVE_HOST=1
			shift 2 ;;
		issue:--method)
			[ $# -ge 2 ] || die "missing value for --method"
			[ "$HAVE_METHOD" = 0 ] || die "duplicate --method"
			METHOD=$2 HAVE_METHOD=1
			shift 2 ;;
		issue:--dns-provider)
			[ $# -ge 2 ] || die "missing value for --dns-provider"
			[ "$HAVE_DNSP" = 0 ] || die "duplicate --dns-provider"
			DNSP=$2 HAVE_DNSP=1
			shift 2 ;;
		issue:--days|renew:--days)
			[ $# -ge 2 ] || die "missing value for --days"
			[ "$HAVE_DAYS" = 0 ] || die "duplicate --days"
			DAYS=$2 HAVE_DAYS=1
			shift 2 ;;
		*) die "unknown argument for $MODE" ;;
	esac
done
if [ "$HAVE_DAYS" = 1 ]; then
	is_num "$DAYS" && [ "$DAYS" -le 89 ] || die "invalid --days (1-89)"
fi
if [ "$HAVE_HOST" = 1 ]; then
	hy2_name "$ARG_HOST" || die "invalid --host"
fi

case "$MODE" in
	issue)
		[ "$HAVE_HOST" = 1 ] || die "missing --host"
		HOST=$ARG_HOST
		# DNS-01 is the default: behind a CDN, HTTP-01 usually cannot reach
		# this VPS
		[ -n "$METHOD" ] || METHOD=dns
		case "$METHOD" in
			dns) dns_provider "$DNSP" || die "--method dns needs a valid --dns-provider (the client's DNS plugin name, e.g. dns_cf for acme.sh, cloudflare for lego)" ;;
			http) [ "$HAVE_DNSP" = 0 ] || die "--dns-provider is only valid with --method dns" ;;
			*) die "invalid --method (dns|http)" ;;
		esac
		detect_client
		need_client
		need_tools
		need_self
		acquire_lock
		load_consumers
		client_get issue || die "the ACME client failed for $HOST; nothing installed"
		apply issued
		install_timer
		say "done"
		;;
	renew)
		read_state || die "no certificate issued by this script yet (run: acme-renew.sh issue --host <domain>); nothing changed"
		[ "$HAVE_HOST" = 0 ] || [ "$ARG_HOST" = "$S_HOST" ] || die "--host is not the issued host; nothing changed"
		need_tools
		acquire_lock
		read_state || die "certificate state changed; retry"
		[ "$HAVE_HOST" = 0 ] || [ "$ARG_HOST" = "$S_HOST" ] || die "--host is not the issued host; nothing changed"
		HOST=$S_HOST METHOD=$S_METHOD DNSP=$S_DNSP CLIENT=$S_CLIENT
		detect_client
		need_client
		[ "$CLIENT" = "$S_CLIENT" ] || die "the certificate was issued with $S_CLIENT, but the client found now is $CLIENT; nothing changed"
		load_consumers
		resume_verify
		DST_CRT="$TLS_DIR/$HOST.crt"
		client_files
		# the client is called only when renewal is due: neither the
		# installed pair nor the client's own copy is valid for more than
		# DAYS days (or the operator passed --force)
		if [ "$FORCE" = 0 ] && heal_pair && is_cert "$DST_CRT" && is_pkey "$TLS_DIR/$HOST.key" \
			&& openssl x509 -noout -checkend $((DAYS * 86400)) -in "$DST_CRT" >/dev/null 2>&1; then
			say "certificate for $HOST is valid for more than $DAYS days: not renewed"
			renew_result not_due
			exit 0
		fi
		if [ "$FORCE" = 0 ] && is_cert "$SRC_CRT" && is_pkey "$SRC_KEY" \
			&& openssl x509 -noout -checkend $((DAYS * 86400)) -in "$SRC_CRT" >/dev/null 2>&1; then
			say "the client's certificate for $HOST is valid for more than $DAYS days: client not called"
			apply renewed
			renew_result "$result"
			exit 0
		fi
		if ! client_get renew; then
			write_state client_failed
			die "the ACME client failed to renew $HOST; installed pair unchanged"
		fi
		apply renewed
		renew_result "$result"
		;;
	verify)
		# v2.3.2: run by homenet-acme-verify.timer after a renewal
		need_tools
		acquire_lock
		read_state || die "no certificate issued by this script yet; nothing to check"
		HOST=$S_HOST METHOD=$S_METHOD DNSP=$S_DNSP CLIENT=$S_CLIENT
		load_consumers
		if [ -f "$PENDING" ]; then
			resume_verify
		elif [ -f "$TLS_DIR/.$HOST.crt.prev" ]; then
			# Pre-marker renewal installed by an earlier version.
			verify_renewal
		fi
		say "done"
		;;
	status)
		detect_client
		say "client: ${CLIENT:-none}"
		if read_state; then
			say "host: $S_HOST"
			say "method: $S_METHOD${S_DNSP:+ ($S_DNSP)}"
			say "issued with: $S_CLIENT"
			say "not_after: $(st not_after)"
			say "last_renew: $(st last_renew)"
			say "last_result: $(st last_result)"
			if [ -f "$STATE_DIR/verify-$S_HOST" ]; then say "verification: pending"; fi
			if [ -f "$TLS_DIR/$S_HOST.crt" ]; then say "certificate: present"; else say "certificate: missing"; fi
		else
			say "no certificate issued by this script"
		fi
		if [ -f "$UNIT_DIR/$TMR" ]; then say "timer: installed"; else say "timer: not installed"; fi
		;;
	install-timer)
		read_state || die "no certificate issued by this script yet (run: acme-renew.sh issue --host <domain>); nothing changed"
		command -v systemctl >/dev/null 2>&1 || die "required tool missing: systemctl; nothing changed"
		command -v cmp >/dev/null 2>&1 || die "required tool missing: cmp; nothing changed"
		need_self
		acquire_lock
		HOST=$S_HOST
		load_consumers
		install_timer
		;;
esac
