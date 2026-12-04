#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Harness for homenet-web/root/etc/init.d/homenet-web: the init script is
# sourced with stubbed uci / ubus / jsonfilter / logger / procd_* so its
# address resolution, fail-closed behaviour and port validation run on any
# POSIX sh (dash, busybox ash, bash) without OpenWrt.
#
# Usage: sh homenet-web/tests/init_test.sh   (exit 0 = all cases pass)

set -u

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
pkg=$(dirname -- "$here")   # the homenet-web package root
INIT="$pkg/root/etc/init.d/homenet-web"
HOTPLUG="$pkg/root/etc/hotplug.d/iface/90-homenet-web"
[ -f "$INIT" ] || { echo "missing $INIT"; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/hnw-init.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT HUP INT TERM

pass=0
fail=0

# run_case <name> ; uses FIX_* variables, writes $work/cmd and $work/log
run_case() {
	: > "$work/cmd"
	: > "$work/log"
	(
		# shellcheck disable=SC1090
		. "$INIT"
		uci() {
			# uci -q get homenet_web.main.<opt>
			case "$3" in
				homenet_web.main.enabled) [ -n "${FIX_ENABLED+x}" ] && { printf '%s\n' "$FIX_ENABLED"; return 0; } ;;
				homenet_web.main.port) [ -n "${FIX_PORT+x}" ] && { printf '%s\n' "$FIX_PORT"; return 0; } ;;
			esac
			return 1
		}
		ubus() {
			[ "${FIX_NOLAN:-0}" = "1" ] && return 4
			printf '{"up":true}\n'
		}
		jsonfilter() {
			case "$2" in
				*ipv4-address*) for a in ${FIX_V4:-}; do printf '%s\n' "$a"; done ;;
				*ipv6-prefix-assignment*) for a in ${FIX_V6PA:-}; do printf '%s\n' "$a"; done ;;
				*ipv6-address*) for a in ${FIX_V6:-}; do printf '%s\n' "$a"; done ;;
			esac
			return 0
		}
		logger() { shift 2; printf '%s\n' "$*" >> "$work/log"; }
		procd_open_instance() { printf 'OPEN %s\n' "$1" >> "$work/cmd"; }
		procd_set_param() {
			if [ "$1" = "command" ]; then
				shift
				printf 'CMD %s\n' "$*" >> "$work/cmd"
			else
				printf 'PARAM %s\n' "$*" >> "$work/cmd"
			fi
		}
		procd_close_instance() { printf 'CLOSE\n' >> "$work/cmd"; }
		HNW_DOCROOT="$work/www"
		mkdir -p "$HNW_DOCROOT"
		: > "$HNW_DOCROOT/index.html"
		start_service
		echo "rc=$?" >> "$work/log"
	)
}

ok() { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; printf '  cmd: %s\n' "$(cat "$work/cmd")"; printf '  log: %s\n' "$(cat "$work/log")"; }

expect_cmd() { # <name> <exact uhttpd argument tail after -n 3>
	if grep -Fqx "CMD uhttpd -f -h $work/www -u /ubus -D -S -R -n 3 $2" "$work/cmd" && grep -q '^PARAM respawn' "$work/cmd"; then ok "$1"; else bad "$1"; fi
}
expect_none() { # <name> <log substring>
	if [ ! -s "$work/cmd" ] && grep -q -- "$2" "$work/log"; then ok "$1"; else bad "$1"; fi
}

reset_fix() { unset FIX_ENABLED FIX_PORT FIX_NOLAN FIX_V4 FIX_V6 FIX_V6PA; }

# 1. IPv4 only, default port
reset_fix; FIX_V4="192.168.1.1"
run_case; expect_cmd "ipv4 only, default port 8090" "-p 192.168.1.1:8090"

# 2. IPv4 + ULA, bracketed
reset_fix; FIX_V4="192.168.1.1"; FIX_V6="fd12:3456:789a::1"
run_case; expect_cmd "ipv4 + ULA bracketed" "-p 192.168.1.1:8090 -p [fd12:3456:789a::1]:8090"

# 3. link-local ignored
reset_fix; FIX_V4="192.168.1.1"; FIX_V6="fe80::1"
run_case; expect_cmd "link-local ignored" "-p 192.168.1.1:8090"

# 4. ULA preferred over global; global used when no ULA
reset_fix; FIX_V4="10.0.0.1"; FIX_V6="2001:db8::1 fd00::5"
run_case; expect_cmd "ULA preferred over global" "-p 10.0.0.1:8090 -p [fd00::5]:8090"
reset_fix; FIX_V4="10.0.0.1"; FIX_V6="fe80::2 2001:db8::7"
run_case; expect_cmd "global used without ULA" "-p 10.0.0.1:8090 -p [2001:db8::7]:8090"

# 5. ULA from the prefix assignment local address
reset_fix; FIX_V4="192.168.8.1"; FIX_V6PA="fd99::1"
run_case; expect_cmd "ULA from prefix assignment" "-p 192.168.8.1:8090 -p [fd99::1]:8090"

# 6. no LAN at all -> fail-closed
reset_fix; FIX_NOLAN=1
run_case; expect_none "no LAN interface -> not started" "fail-closed"

# 7. LAN without IPv4 (only IPv6) -> fail-closed
reset_fix; FIX_V6="fd12::1"
run_case; expect_none "no LAN IPv4 -> not started" "fail-closed"

# 8. unspecified / loopback IPv4 never bound
reset_fix; FIX_V4="0.0.0.0 127.0.0.1"
run_case; expect_none "0.0.0.0 / loopback refused" "fail-closed"

# 9. custom valid port
reset_fix; FIX_V4="192.168.1.1"; FIX_PORT="18090"
run_case; expect_cmd "custom port 18090" "-p 192.168.1.1:18090"

# 10. reserved / invalid ports
for p in 80 443 9090; do
	reset_fix; FIX_V4="192.168.1.1"; FIX_PORT="$p"
	run_case; expect_none "port $p rejected" "reserved"
done
for p in 1023 65536 0 abc 8090x 08090 ""; do
	reset_fix; FIX_V4="192.168.1.1"; FIX_PORT="$p"
	run_case
	if [ -z "$p" ]; then expect_cmd "empty port -> default 8090" "-p 192.168.1.1:8090"; else expect_none "port '$p' rejected" "invalid port"; fi
done

# 11. disabled -> not started
reset_fix; FIX_V4="192.168.1.1"; FIX_ENABLED=0
run_case; expect_none "enabled=0 -> not started" "disabled"

# 12. static guarantees of the script text
if grep -v '^[[:space:]]*#' "$INIT" | grep -Eq '(^|[[:space:]])-(a|X)([[:space:]]|$)'; then bad "no -a / -X in init script"; else ok "no -a / -X in init script"; fi
if grep -v '^[[:space:]]*#' "$INIT" | grep -Eq '0\.0\.0\.0|\[::\]:|/etc/config/uhttpd|firewall|iptables|nft '; then bad "no wildcard / uhttpd config / firewall"; else ok "no wildcard / uhttpd config / firewall"; fi

# 13. hotplug: only ifup on lan restarts an enabled service
hp_case() { # <ACTION> <INTERFACE> <enabled 0|1> <expect restart 0|1> <name>
	: > "$work/hp"
	mkdir -p "$work/etc/init.d"
	cat > "$work/etc/init.d/homenet-web" <<EOF
#!/bin/sh
case "\$1" in
	enabled) [ "$3" = "1" ] ;;
	restart) echo restart >> "$work/hp" ;;
esac
EOF
	chmod 0755 "$work/etc/init.d/homenet-web"
	sed "s#/etc/init.d/homenet-web#$work/etc/init.d/homenet-web#g" "$HOTPLUG" > "$work/hotplug.sh"
	ACTION=$1 INTERFACE=$2 sh "$work/hotplug.sh"
	if [ "$4" = "1" ]; then grep -q restart "$work/hp" && ok "$5" || bad "$5"; else [ ! -s "$work/hp" ] && ok "$5" || bad "$5"; fi
}
hp_case ifup lan 1 1 "hotplug ifup lan restarts"
hp_case ifup wan 1 0 "hotplug ifup wan ignored"
hp_case ifdown lan 1 0 "hotplug ifdown lan ignored"
hp_case ifup lan 0 0 "hotplug disabled service not restarted"

printf '%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
