#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# HomeNetwork Toolkit: own-domain TLS certificate issue / renewal for the
# vless-ws-tls nodes (v1.3 B3c; the restart/verify coupling was removed in
# v4.0.0). Runs on the VPS only, by an operator or by homenet-acme-renew.timer;
# the router never runs it.
#
set -eu
umask 077
R="${HOMENET_DEPLOY_ROOT:-}"
STATE_DIR="$R/var/lib/homenet-deploy"
CONF_DIR="$R/etc/homenet-xray"
TLS_DIR="$CONF_DIR/tls"
ACME_STATE="$CONF_DIR/acme-state.json"
SELF_INST="$STATE_DIR/acme-renew.sh"
UNIT_DIR="$R/etc/systemd/system"
SVC="homenet-acme-renew.service"
TMR="homenet-acme-renew.timer"
LOCK="$STATE_DIR/cleanup.lock"
LOCK_HELD=""
NEW_CRT="" NEW_KEY=""
say() { printf 'homenet-acme: %s\n' "$1"; }
die() { printf 'homenet-acme: ERROR %s\n' "$1" >&2; exit 1; }
is_num() { case "$1" in ''|*[!0-9]*|0*) return 1 ;; esac; [ ${#1} -le 10 ]; }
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
dns_provider() {
	case "$1" in ''|*[!abcdefghijklmnopqrstuvwxyz0123456789_]*) return 1 ;; esac
	[ ${#1} -le 40 ]
}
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
trap 'exit 143' TERM
trap 'exit 130' INT
trap 'exit 129' HUP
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
	for t in openssl cmp sed date systemctl awk grep sha256sum; do
		command -v "$t" >/dev/null 2>&1 || die "required tool missing: $t (openssl is needed for the pair and chain checks); nothing changed"
	done
}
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
			[ "$rc" = 0 ] || [ "$rc" = 2 ]
			return
		fi
		FF=""
		if [ "$FORCE" = 1 ]; then FF="--force"; fi
		if [ -d "$ACME_HOME/${HOST}_ecc" ]; then
			"$CLIENT_BIN" --renew -d "$HOST" $FF --ecc >&2 || rc=$?
		else
			"$CLIENT_BIN" --renew -d "$HOST" $FF >&2 || rc=$?
		fi
		[ "$rc" = 0 ] || [ "$rc" = 2 ]
		return
	fi
	if [ "$METHOD" = dns ]; then CH="--dns $DNSP"; else CH="--http"; fi
	if [ "$act" = issue ] || [ "$FORCE" = 1 ]; then
		"$CLIENT_BIN" --path "$LEGO_DIR" --accept-tos --domains "$HOST" $CH run >&2 || rc=$?
	else
		"$CLIENT_BIN" --path "$LEGO_DIR" --accept-tos --domains "$HOST" $CH renew --days "$DAYS" >&2 || rc=$?
	fi
	return "$rc"
}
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
enc_key() { grep -Eq '^-+BEGIN ENCRYPTED PRIVATE KEY|^Proc-Type: 4,ENCRYPTED' "$1" 2>/dev/null; }
pair_ok() {
	enc_key "$2" && return 1
	a=$(openssl x509 -noout -pubkey -in "$1" 2>/dev/null) || return 1
	b=$(openssl pkey -pubout -passin pass: -in "$2" </dev/null 2>/dev/null) || return 1
	[ -n "$a" ] && [ "$a" = "$b" ]
}
heal_pair() {
	K="$TLS_DIR/$HOST.key" PC="$TLS_DIR/.$HOST.crt.prev" PK="$TLS_DIR/.$HOST.key.prev"
	{ [ -f "$DST_CRT" ] && [ -f "$K" ]; } || return 0
	pair_ok "$DST_CRT" "$K" && return 0
	{ [ -f "$PC" ] && [ -f "$PK" ] && pair_ok "$PC" "$PK"; } || return 1
	mv -f "$PK" "$K"
	mv -f "$PC" "$DST_CRT"
	say "installed certificate and key did not match (interrupted install): previous pair restored"
}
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
renew_result() {
	say "renew_result: $1 host=$HOST not_after=$(not_after) chain_sha256=$(chain_sha)"
	say "done"
}
not_after() {
	raw=$(openssl x509 -noout -enddate -in "$DST_CRT" 2>/dev/null | sed -n 's/^notAfter=//p')
	iso=$(date -u -d "$raw" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || true)
	case "$iso" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z) printf '%s' "$iso" ;; esac
}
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
apply() {
	result=$1
	DST_CRT="$TLS_DIR/$HOST.crt" DST_KEY="$TLS_DIR/$HOST.key"
	client_files
	if ! { is_cert "$SRC_CRT" && is_pkey "$SRC_KEY"; }; then
		[ "$result" = issued ] || write_state client_failed
		die "the ACME client left no usable certificate / key pair for $HOST; nothing installed"
	fi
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
		say "certificate for $HOST unchanged: nothing to install"
		return 0
	fi
	if [ -f "$DST_CRT" ] && [ -f "$DST_KEY" ]; then
		cp -p "$DST_CRT" "$PREV_CRT"
		cp -p "$DST_KEY" "$PREV_KEY"
	fi
	chmod 644 "$NEW_CRT"
	chmod 600 "$NEW_KEY"
	mv -f "$NEW_KEY" "$DST_KEY"
	mv -f "$NEW_CRT" "$DST_CRT"
	NEW_CRT="" NEW_KEY=""
	rm -f "$PREV_CRT" "$PREV_KEY"
	say "certificate for $HOST installed at /etc/homenet-xray/tls/$HOST.crt"
	report_docker_nodes
	write_state "$result"
}
report_docker_nodes() {
	command -v docker >/dev/null 2>&1 || return 0
	n=$(docker ps -q --filter "label=homenet.cert=$HOST" 2>/dev/null | wc -l)
	[ "$n" -gt 0 ] || return 0
	say "$n Docker node(s) use this certificate; they load it without a restart (sing-box at once, Xray within an hour)"
}
unit_text() {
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
ExecStart=/bin/sh /var/lib/homenet-deploy/acme-renew.sh renew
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
need_self() {
	if [ -f "$0" ] && [ -r "$0" ] && [ -s "$0" ] && head -n 1 "$0" | grep -q '^#!/bin/sh'; then
		return 0
	fi
	die "run this script from a file path (e.g. sh /root/acme-renew.sh $MODE ...), not from a pipe or stdin: the timer needs a copy of it; nothing changed"
}
cleanup_verify_units() {
	removed=0
	for u in homenet-acme-verify.timer homenet-acme-verify.service; do
		if [ -f "$UNIT_DIR/$u" ] || [ -f "$UNIT_DIR/$u.tmp" ]; then
			systemctl stop "$u" >/dev/null 2>&1 || true
			systemctl disable "$u" >/dev/null 2>&1 || true
			rm -f "$UNIT_DIR/$u" "$UNIT_DIR/$u.tmp"
			removed=1
		fi
	done
	if [ "$removed" = 1 ]; then
		systemctl daemon-reload >/dev/null 2>&1 || true
		say "obsolete certificate verify timer removed"
	fi
}
install_timer() {
	need_self
	CHANGED=0
	if ! cmp -s "$0" "$SELF_INST"; then
		cp "$0" "$SELF_INST.tmp"
		chmod 700 "$SELF_INST.tmp"
		mv -f "$SELF_INST.tmp" "$SELF_INST"
		CHANGED=1
	fi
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
	cleanup_verify_units
}
MODE=${1:-}
if [ $# -gt 0 ]; then shift; fi
ARG_HOST="" METHOD="" DNSP="" DAYS=30 HAVE_HOST=0 HAVE_METHOD=0 HAVE_DNSP=0 HAVE_DAYS=0 FORCE=0
case "$MODE" in
	issue|renew|status|install-timer|verify) ;;
	*) die "usage: acme-renew.sh issue --host H [--method dns|http] [--dns-provider P] [--days N] | renew [--host H] [--days N] [--force] | status | install-timer | verify (no-op)" ;;
esac
while [ $# -gt 0 ]; do
	case "$MODE:$1" in
		renew:--force)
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
		client_get issue || die "the ACME client failed for $HOST; nothing installed"
		apply issued
		install_timer
		say "done"
		;;
	renew)
		read_state || die "no certificate issued by this script yet (run: acme-renew.sh issue --host <domain>); nothing changed"
		[ "$HAVE_HOST" = 0 ] || [ "$ARG_HOST" = "$S_HOST" ] || die "--host is not the issued host; nothing changed"
		HOST=$S_HOST METHOD=$S_METHOD DNSP=$S_DNSP
		detect_client
		need_client
		[ "$CLIENT" = "$S_CLIENT" ] || die "the certificate was issued with $S_CLIENT, but the client found now is $CLIENT; nothing changed"
		need_tools
		acquire_lock
		DST_CRT="$TLS_DIR/$HOST.crt"
		client_files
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
		cleanup_verify_units
		say "renewal verification is no longer needed: the pair is installed in place and the nodes re-read it; nothing was restarted"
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
			if [ -f "$TLS_DIR/$S_HOST.crt" ]; then
			say "certificate: present"
			DST_CRT="$TLS_DIR/$S_HOST.crt"
			say "certificate_sha256: $(chain_sha)"
			if [ -f "$TLS_DIR/$S_HOST.key" ] && pair_ok "$TLS_DIR/$S_HOST.crt" "$TLS_DIR/$S_HOST.key"; then
				say "certificate_key_pair: match"
			else
				say "certificate_key_pair: mismatch"
			fi
		else
			say "certificate: missing"
		fi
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
		install_timer
		;;
esac
