# SPDX-License-Identifier: GPL-3.0-or-later
# shellcheck shell=sh
# Embedded into the init script. Only prepare_paths may acquire resources.
# They belong to the managed exit, never to status or an external publisher.
ts_group() {
	local p cg root
	p=$(pidof tailscaled) || return 1
	case "$p" in ''|*[!0-9]*) return 1 ;; esac
	cg=$(awk -F: '$1=="0"{sub("^/","",$3);print $3}' "/proc/$p/cgroup") || return 1
	case "$cg" in /*|*..*|*[!a-zA-Z0-9_./-]*) return 1 ;; *tailscale*) ;; *) return 1 ;; esac
	root="/sys/fs/cgroup/$cg"
	[ "$(cat "$root/cgroup.procs")" = "$p" ] || return 1
	for child in "$root"/*/cgroup.procs; do [ ! -e "$child" ] || return 1; done
	echo "$cg"
}

# Match only the daemon's existing private cgroup and local resolvers.
# A stable, explicit comment and the exact match are required for removal.
dns_rules() {
	local tool addr proto op cg
	read -r cg < "$ram/group" || return 1
	case "$cg" in /*|*..*|*[!a-zA-Z0-9_./-]*) return 1 ;; *tailscale*) ;; *) return 1 ;; esac
	op=$1
	for tool in iptables ip6tables; do
		addr=127.0.0.1
		[ "$tool" = iptables ] || addr=::1
		for proto in udp tcp; do
			set -- -o lo -d "$addr" -p "$proto" --dport 53 -m cgroup --path "$cg" -m comment --comment HNtsDNS -j REDIRECT --to-ports 39754
			if "$tool" -w 2 -t nat -C OUTPUT "$@" >/dev/null 2>&1; then
				[ "$op" != del ] || "$tool" -w 2 -t nat -D OUTPUT "$@" || return 1
			elif [ "$op" = add ]; then
				"$tool" -w 2 -t nat -I OUTPUT 1 "$@" || return 1
			elif [ "$op" != del ]; then return 1
			fi
		done
	done
}

dns_process() {
	local p
	[ -s "$ram/dns.pid" ] && read -r p < "$ram/dns.pid" || return 1
	case "$p" in ''|0|*[!0-9]*) return 1 ;; esac
	[ -r "/proc/$p/cmdline" ] && [ "$(cat "/proc/$p/comm")" = dnsmasq ] &&
		tr '\000' '\n' <"/proc/$p/cmdline" | grep -Fxq "$ram/dns.conf" || return 1
	echo "$p"
}

scoped_dns() {
	local cg p
	cg=$(ts_group) && [ "$cg" = "$(cat "$ram/group")" ] && p=$(dns_process) || return 1
	grep -Eq '^State:[[:space:]]+[SR]' "/proc/$p/status" &&
		grep -Fxq "server=127.0.0.1#$dns" "$ram/dns.conf" &&
		netstat -lnup 2>/dev/null | awk -v p="$p/dnsmasq" '$NF==p && $4=="127.0.0.1:39754"{a=1} $NF==p && $4=="::1:39754"{b=1} END{exit !(a&&b)}' &&
		dns_rules check || return 1
	[ "$1" != local ] || return 0
	# Only on activation or recovery. Never move the observer or tailscaled.
	sh -c 'echo $$ >"/sys/fs/cgroup/$1/cgroup.procs" || exit 1
		for resolver in 127.0.0.1 ::1; do
			nslookup example.org "$resolver" 2>/dev/null | grep -Eq "^Address.*198[.](18|19)[.]" || exit 1
		done' sh "$cg"
}

stop_dns() {
	local p
	[ -f "$ram/group" ] || return 0
	dns_rules del || return 1
	if p=$(dns_process); then
		kill -TERM "$p" || return 1
		kill -CONT "$p" 2>/dev/null || :
	fi
	rm -f "$ram/group" "$ram/dns.conf" "$ram/dns.pid"
}

start_dns() {
	local cg dns tool
	[ "$(uci -q get openclash.config.enable_redirect_dns)" = 2 ] || return 1
	case "$(uci -q get openclash.config.en_mode)" in fake-ip*tun*) ;; *) return 1 ;; esac
	dns=$(uci -q get openclash.config.dns_port)
	case "$dns" in ''|*[!0-9]*|53|39754) return 1 ;; esac
	[ "$dns" -gt 0 ] && [ "$dns" -lt 65536 ] && cg=$(ts_group) || return 1
	if [ -f "$ram/group" ]; then
		[ "$cg" = "$(cat "$ram/group")" ] || return 1
		if dns_process >/dev/null; then
			grep -Fxq "server=127.0.0.1#$dns" "$ram/dns.conf" && dns_rules add
			return
		fi
	else
		for tool in iptables ip6tables; do
			"$tool" -w 2 -t nat -S OUTPUT 2>/dev/null | grep -q HNtsDNS && return 1
		done
		"$tool" -w 2 -t nat -S OUTPUT >/dev/null 2>&1 || return 1
		echo "$cg" >"$ram/group" || return 1
	fi
	cat >"$ram/dns.conf" <<EOF
port=39754
bind-interfaces
listen-address=127.0.0.1,::1
no-resolv
no-poll
no-hosts
cache-size=0
max-ttl=30
server=/tailscale.com/tailscale.io/ts.net/127.0.0.1#53
server=127.0.0.1#$dns
EOF
	dnsmasq --test -C "$ram/dns.conf" >/dev/null 2>&1 &&
		dnsmasq -C "$ram/dns.conf" -x "$ram/dns.pid" &&
		dns_process >/dev/null && dns_rules add
}

# Preserve identity on the verified local TUN only. Keep WAN masquerade.
# Match the existing Tailscale mask/value, which vary between firmwares.
ts_nat() {
	nft -a list chain ip nat ts-postrouting 2>/dev/null
}
source_handle() {
	awk -v d="\"$1\"" -v m="$2" -v v="$3" '
		/comment "HNtsSource"/ {
			n++
			if ($1=="oifname" && $2==d && $3=="ip" && $4=="saddr" && $5=="100.64.0.0/10" &&
			    $6=="meta" && $7=="mark" && $8=="&" && $9==m && $10=="==" && $11==v &&
			    $12=="counter" && $17=="return" && $20=="#" && $21=="handle" && $22~/^[0-9]+$/) h=$22
		} END{if(n!=1 || !h)exit 1;print h}'
}
undo_paths() {
	local d m v h raw
	if [ -s "$ram/source" ]; then
		read -r d m v < "$ram/source" || return 1
		raw=$(ts_nat) || raw=
		if echo "$raw" | grep -q HNtsSource; then
			h=$(echo "$raw" | source_handle "$d" "$m" "$v") &&
				nft delete rule ip nat ts-postrouting handle "$h" || return 1
		elif [ -z "$raw" ]; then
			nft list tables >/dev/null 2>&1 || return 1
		fi
		rm -f "$ram/source"
	fi
	if [ -s "$ram/return6" ]; then
		read -r m < "$ram/return6" || return 1
		raw=$(ip -6 rule show) || return 1
		if echo "$raw" | grep -q '^49:'; then
			echo "$raw" | return_owned "$m" && ip -6 rule del pref 49 to fd7a:115c:a1e0::/48 fwmark "$m" lookup 52 || return 1
		fi
		rm -f "$ram/return6"
	fi
	stop_dns
}
return_owned() {
	awk -v m="$1" '$1=="49:"{n++;if(NF==9 && $2=="from" && $3=="all" && $4=="to" && $5=="fd7a:115c:a1e0::/48" && $6=="fwmark" && $7==m && $8=="lookup" && $9=="52")ok=1} END{exit !(ok&&n==1)}'
}
return_path() {
	local r
	[ -n "${oc6:-}" ] || [ ! -f "$ram/return6" ] || return 1
	[ -n "${oc6:-}" ] || return 0
	r=$(ip -6 rule show) || return 1
	# Only when OpenClash's marked lookup actually precedes Tailscale.
	if ! echo "$r" | awk -v m="$oc6" '
		$4=="fwmark" && ($5==m || $5==m"/0xffffffff") && $6=="lookup"{p=1}
		$2=="from" && $3=="all" && $4=="lookup" && $5=="52"{exit}
		END{exit !p || $5!="52"}'; then
		[ ! -e "$ram/return6" ]; return
	fi
	ip -6 route show table 52 | awk -v d="$dev" '
		$2!="dev" || $3!=d || $1=="default" || $1=="::/0" || /linkdown/{bad=1}
		$1~/^fd7a:115c:a1e0:/{hit=1} END{exit bad || !hit}' || return 1
	if echo "$r" | grep -q '^49:'; then
		[ -s "$ram/return6" ] && [ "$(cat "$ram/return6")" = "$oc6" ] && echo "$r" | return_owned "$oc6"
		return
	fi
	[ "$1" = add ] && echo "$oc6" >"$ram/return6" &&
		ip -6 rule add pref 49 to fd7a:115c:a1e0::/48 fwmark "$oc6" lookup 52 &&
		ip -6 rule show | return_owned "$oc6"
}
source_path() {
	local raw pair mask value
	if [ -z "${oc4:-}" ] || [ "$backend_path" != nft ] || ! raw=$(ts_nat); then
		[ ! -f "$ram/source" ]; return
	fi
	pair=$(echo "$raw" | awk '
		/ masquerade/ {
			if($1=="meta" && $2=="mark" && $3=="&" && $4~/^0x[0-9a-f]+$/ && $5=="==" && $6~/^0x[0-9a-f]+$/ &&
			($7=="masquerade" || ($7=="counter" && $12=="masquerade"))) print $4,$6
			else print "unknown"
		}')
	if [ -z "$pair" ]; then [ ! -f "$ram/source" ]; return; fi
	set -- "$1" $pair
	[ "$#" = 3 ] && [ "$(( $2 & $3 ))" -ne 0 ] || return 1
	mask=$2 value=$3
	if echo "$raw" | grep -q HNtsSource; then
		[ -s "$ram/source" ] && [ "$(cat "$ram/source")" = "$oc4 $pair" ] &&
			echo "$raw" | source_handle "$oc4" "$mask" "$value" >/dev/null
		return
	fi
	[ "$1" = add ] && echo "$oc4 $pair" >"$ram/source" &&
		nft insert rule ip nat ts-postrouting oifname "\"$oc4\"" ip saddr 100.64.0.0/10 meta mark '&' "$mask" == "$value" counter return comment '"HNtsSource"' &&
		ts_nat | source_handle "$oc4" "$mask" "$value" >/dev/null
}

paths_ready() {
	source_path check && return_path check
}
prepare_paths() {
	room_for_access && routing_ready && source_path add && return_path add &&
		{ dns_local || start_dns; }
}
