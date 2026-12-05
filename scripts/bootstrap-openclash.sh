#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# bootstrap-openclash.sh: idempotent clean-environment setup of the
# OpenClash dependencies HomeNetwork Toolkit needs, on OpenWrt 21.02 (fw3)
# and later (fw4). Runs on the router; POSIX sh, BusyBox-safe.
#
#   bootstrap-openclash.sh [--check]            report only (default)
#   bootstrap-openclash.sh --apply [--force]
#       [--openclash-ipk FILE --openclash-sha256 HEX]
#
# For clean environments only (a freshly flashed OpenWrt). Guarantees:
#   - --check (the default) changes nothing: it detects fw3 / fw4, the
#     package manager (opkg or apk) and the missing packages and prints a
#     summary;
#   - --apply only installs missing packages through the package manager,
#     whose feed signature check must be enabled (opkg check_signature /
#     apk keys); no --force-* option is ever passed; nothing is removed;
#   - it never downloads anything itself. A luci-app-openclash IPK is only
#     installed from a local FILE whose sha256 equals the operator's pin
#     --openclash-sha256 (fail closed otherwise); the Mihomo core is never
#     fetched, only reported;
#   - it never modifies firewall zones, network config or an existing
#     OpenClash config: /etc/config/{firewall,network,openclash,dhcp} and
#     /etc/openclash/config are hashed before and after --apply and any
#     change is reported as an error;
#   - dnsmasq is never swapped for dnsmasq-full automatically (that removes
#     the running DNS server): it is reported as action_required;
#   - it refuses to run on GL.iNet firmware or an unidentifiable device
#     (unless --force) and always on one vendor board (board_name, sysinfo /
#     device-tree model or board.json), whatever the options.
#
# The dependency list mirrors the router environment check (homenet doctor
# --env, internal/runtime/envcheck.go) plus the TPROXY module of the
# detected firewall. HOMENET_BOOTSTRAP_ROOT prefixes every file path (tests
# run in a temporary root); it is empty in production.
set -eu
umask 022

R="${HOMENET_BOOTSTRAP_ROOT:-}"
MODE=check FORCE=0 IPK="" PIN=""

say() { printf 'bootstrap: %s\n' "$1"; }
die() { printf 'bootstrap: ERROR %s\n' "$1" >&2; exit 1; }

while [ $# -gt 0 ]; do
	case "$1" in
		--check) MODE=check; shift ;;
		--apply) MODE=apply; shift ;;
		--force) FORCE=1; shift ;;
		--openclash-ipk)
			[ $# -ge 2 ] || die "missing value for --openclash-ipk"
			IPK=$2; shift 2 ;;
		--openclash-sha256)
			[ $# -ge 2 ] || die "missing value for --openclash-sha256"
			PIN=$2; shift 2 ;;
		-h|--help)
			sed -n '4,12p' "$0"; exit 0 ;;
		*) die "unknown argument" ;;
	esac
done
if [ -n "$IPK$PIN" ]; then
	[ -n "$IPK" ] && [ -n "$PIN" ] || die "--openclash-ipk and --openclash-sha256 go together"
	case "$PIN" in *[!0123456789abcdef]*) die "invalid --openclash-sha256" ;; esac
	[ ${#PIN} -eq 64 ] || die "invalid --openclash-sha256"
	case "$IPK" in /*) ;; *) die "--openclash-ipk must be an absolute path" ;; esac
fi

# ---- guard: never on GL.iNet firmware (one vendor board: never, even --force) ----
# Identity sources (lowercased, joined): /tmp/sysinfo/board_name and
# /tmp/sysinfo/model, /proc/device-tree/model (NUL-terminated) and the
# model id / name of /etc/board.json. Any source naming the refused board refuses
# unconditionally; GL.iNet firmware markers refuse unless --force; when no
# source is readable at all the device is unidentified: refused unless
# --force (the board refusal still applies to every source that exists).
IDENT="" SEEN=0
for f in /tmp/sysinfo/board_name /tmp/sysinfo/model /proc/device-tree/model; do
	if [ -r "$R$f" ] && [ -s "$R$f" ]; then
		IDENT="$IDENT $(tr -d '\000' < "$R$f" | tr '[:upper:]' '[:lower:]')"
		SEEN=1
	fi
done
if [ -r "$R/etc/board.json" ] && [ -s "$R/etc/board.json" ]; then
	# the "model" object's "id" and "name" (one line each in the
	# board_detect output; the values are matched case-insensitively)
	IDENT="$IDENT $(sed -nE 's/^[[:space:]]*"(id|name)"[[:space:]]*:[[:space:]]*"([^"]*)".*/\2/p' "$R/etc/board.json" | tr '[:upper:]' '[:lower:]' | tr '\n' ' ')"
	SEEN=1
fi
case "$IDENT" in
	*be3600*|*"be 3600"*|*be-3600*) die "unsupported vendor board detected: this script never runs on it (clean environments only); nothing changed" ;;
esac
GL=0
if [ -e "$R/etc/glversion" ] || [ -d "$R/usr/share/glinet" ]; then
	GL=1
fi
case "$IDENT" in *glinet*|*gl.inet*|*gl-inet*|*" gl-"*) GL=1 ;; esac
if [ -r "$R/etc/openwrt_release" ] && grep -qi 'gl[.-]*inet' "$R/etc/openwrt_release"; then
	GL=1
fi
if [ "$GL" = 1 ] && [ "$FORCE" = 0 ]; then
	die "GL.iNet firmware detected: refused (clean OpenWrt only; --force overrides, except on the unsupported vendor board); nothing changed"
fi
if [ "$SEEN" = 0 ] && [ "$FORCE" = 0 ]; then
	die "device model unknown (no board_name, device-tree model or board.json): refused (--force overrides); nothing changed"
fi

# ---- detection ----
[ -r "$R/etc/openwrt_release" ] || die "not OpenWrt (no /etc/openwrt_release); nothing changed"
REL=$(sed -n "s/^DISTRIB_RELEASE=['\"]\{0,1\}\([^'\"]*\)['\"]\{0,1\}$/\1/p" "$R/etc/openwrt_release")
case "$REL" in
	''|19.*|18.*|17.*) die "OpenWrt ${REL:-unknown} is older than 21.02; nothing changed" ;;
esac

if [ -x "$R/sbin/fw4" ]; then
	FW=fw4 TPROXY=kmod-nft-tproxy
elif [ -x "$R/sbin/fw3" ]; then
	FW=fw3 TPROXY=iptables-mod-tproxy
else
	FW=none TPROXY=""
fi

if command -v apk >/dev/null 2>&1 && [ -d "$R/lib/apk/db" ]; then
	PM=apk
elif command -v opkg >/dev/null 2>&1; then
	PM=opkg
else
	die "no package manager (opkg / apk) found; nothing changed"
fi

installed() {
	if [ "$PM" = apk ]; then
		grep -qx "P:$1" "$R/lib/apk/db/installed" 2>/dev/null
	else
		[ -f "$R/usr/lib/opkg/info/$1.control" ]
	fi
}

# homenet (bash, curl, ca-bundle) + the OpenClash runtime the environment
# check expects, + the TPROXY module of the detected firewall
DEPS="bash curl ca-bundle ip-full jsonfilter kmod-tun unzip ruby ruby-yaml $TPROXY"
MISSING=""
for p in $DEPS; do
	installed "$p" || MISSING="$MISSING $p"
done
MISSING=${MISSING# }
DNSMASQ=ok
if ! installed dnsmasq-full; then
	if installed dnsmasq; then
		DNSMASQ=action_required
	else
		MISSING="$MISSING${MISSING:+ }dnsmasq-full"
	fi
fi
OPENCLASH=missing
installed luci-app-openclash && OPENCLASH=installed
CORE=missing
[ -x "$R/etc/openclash/core/clash_meta" ] && CORE=present

sigcheck() {
	if [ "$PM" = apk ]; then
		[ -d "$R/etc/apk/keys" ] && [ -n "$(ls -A "$R/etc/apk/keys" 2>/dev/null)" ]
	else
		grep -Eq '^[[:space:]]*option[[:space:]]+check_signature' "$R/etc/opkg.conf" 2>/dev/null
	fi
}
SIG=enabled
sigcheck || SIG=disabled

# protected config: hashed before and after --apply
PROTECTED="/etc/config/firewall /etc/config/network /etc/config/openclash /etc/config/dhcp"
snapshot() {
	for f in $PROTECTED; do
		if [ -f "$R$f" ]; then
			printf '%s %s\n' "$f" "$(sha256sum < "$R$f" | awk '{print $1}')"
		else
			printf '%s absent\n' "$f"
		fi
	done
	if [ -d "$R/etc/openclash/config" ]; then
		find "$R/etc/openclash/config" -type f 2>/dev/null | LC_ALL=C sort | while IFS= read -r f; do
			printf '%s %s\n' "${f#"$R"}" "$(sha256sum < "$f" | awk '{print $1}')"
		done
	fi
}

summary() {
	say "mode: $MODE"
	say "openwrt: $REL"
	say "firewall: $FW"
	say "package manager: $PM (signature check $SIG)"
	say "missing packages: ${MISSING:-none}"
	say "dnsmasq-full: $DNSMASQ"
	say "luci-app-openclash: $OPENCLASH"
	say "mihomo core: $CORE (never downloaded here)"
}

if [ "$MODE" = check ]; then
	summary
	[ "$FW" = none ] && say "note: no fw3 / fw4 found"
	[ "$DNSMASQ" = action_required ] && say "note: dnsmasq is installed; replace it with dnsmasq-full by hand (this script never removes packages)"
	say "check only: nothing changed"
	exit 0
fi

# ---- apply ----
[ "$FW" != none ] || die "no fw3 / fw4 found; nothing changed"
[ "$SIG" = enabled ] || die "package signature check is disabled; refusing to install unverified packages; nothing changed"
if [ -n "$IPK" ]; then
	[ "$PM" = opkg ] || die "--openclash-ipk is opkg only; nothing changed"
	[ -f "$R$IPK" ] || die "--openclash-ipk not found; nothing changed"
	GOT=$(sha256sum < "$R$IPK" | awk '{print $1}')
	[ "$GOT" = "$PIN" ] || die "luci-app-openclash IPK sha256 mismatch (fail closed); nothing changed"
fi
BEFORE=$(snapshot)
if [ -n "$MISSING" ]; then
	if [ "$PM" = apk ]; then
		apk update >/dev/null || die "apk update failed"
		# shellcheck disable=SC2086 # MISSING is a closed list of package names
		apk add $MISSING || die "apk add failed"
	else
		opkg update >/dev/null || die "opkg update failed"
		# shellcheck disable=SC2086 # MISSING is a closed list of package names
		opkg install $MISSING || die "opkg install failed"
	fi
	say "installed: $MISSING"
else
	say "dependencies already installed"
fi
if [ -n "$IPK" ]; then
	if [ "$OPENCLASH" = installed ]; then
		say "luci-app-openclash already installed: local IPK not reinstalled"
	else
		opkg install "$R$IPK" || die "luci-app-openclash install failed"
		OPENCLASH=installed
		say "luci-app-openclash installed from the pinned local IPK"
	fi
fi
AFTER=$(snapshot)
# every protected file that existed before is byte-identical (a package
# may only create its default config where none existed)
CHANGED=$(printf '%s\n' "$BEFORE" | while IFS= read -r l; do
	case "$l" in *" absent") continue ;; esac
	printf '%s\n' "$AFTER" | grep -qxF "$l" || printf '%s\n' "${l% *}"
done)
[ -z "$CHANGED" ] || die "protected config changed during install: $(printf '%s' "$CHANGED" | tr '\n' ' ')- inspect it by hand"
MISSING=""
for p in $DEPS; do
	installed "$p" || MISSING="$MISSING $p"
done
MISSING=${MISSING# }
summary
say "protected config unchanged"
[ -z "$MISSING" ] || die "still missing after install: $MISSING"
say "done"
