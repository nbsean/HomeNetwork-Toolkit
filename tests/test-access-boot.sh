#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Exercise the real shell on a throwaway rc.d tree, never host init scripts.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export fixture="$tmp"
mkdir -p "$tmp/rc.d" "$tmp/init.d"
cat > "$tmp/init.d/tailscale" <<'EOF'
#!/bin/sh
set -eu
case "$1" in
	enable) ln -s ../init.d/tailscale "$fixture/rc.d/S80tailscale" ;;
	disable) rm "$fixture/rc.d/S80tailscale" ;;
	enabled) test -x "$fixture/rc.d/S80tailscale" ;;
	start) echo start >> "$fixture/log" ;;
	*) exit 1 ;;
esac
EOF
chmod +x "$tmp/init.d/tailscale"
sed -e '/^# @paths$/r packaging/homenet-access/paths.sh' -e "s|/proc/\\\$pid/cmdline|$tmp/cmdline|g" -e "s|/var/etc/dnsmasq.conf|$tmp/dnsmasq.conf|g" \
	-e "s|/etc/rc.d|$tmp/rc.d|g" -e "s|/etc/init.d|$tmp/init.d|g" \
	-e "s|/proc/net/|$tmp/|g" -e "s|/proc/meminfo|$tmp/meminfo|g" \
	-e "s|/sys/class/net/|$tmp/net/|g" \
	-e "s|/usr/bin/homenet-access|$tmp/fake-access|g" \
	-e "s|/var/run/homenet-access|$tmp/ram|g" \
	-e "s|/etc/homenet/ts-exit-boot|$tmp/marker|g" -e "s|/etc/resolv.conf|$tmp/resolv.conf|g" \
	packaging/homenet-access/boot.init > "$tmp/boot"
extra_command() { :; }
enabled() { name=homenet-access; test -e "$fixture/armed"; }
enable() { name=homenet-access; touch "$fixture/armed"; }
for action in observe wait_ready release guard_state confirm_observer start stop; do
	(
		. "$tmp/boot"
		case "$action" in
			start|stop) test "$USE_PROCD" = 1 ;;
			*) test -z "$USE_PROCD" ;;
		esac
	)
done
action=start
. "$tmp/boot"
mkdir "$ram"
pending=$tmp/pending
mkdir -p "$tmp/net/mobile0/statistics"
echo 0 > "$tmp/net/mobile0/statistics/rx_packets"
observed() { return 0; }
mobile_device() { echo mobile0; }
ip() {
	if [ "$2" = route ] && [ "$1" = -6 ] && [ "${local6:-0}" = 1 ]; then echo "local default dev lo"; return; fi
	if [ "$2" = route ]; then echo "default dev ${tundev:-utun}"; return; fi
	case "$3" in
		show)
			echo '1888: from all fwmark 0x162 lookup 354'
			echo '0: from all lookup local'
			if [ -e "$tmp/rule$1" ]; then echo "9: from all iif $(cat "$tmp/rule$1") prohibit"; fi ;;
		add) [ ! -e "$tmp/rule$1" ] && echo "$7" >"$tmp/rule$1" ;;
		del) [ "$(cat "$tmp/rule$1")" = "$7" ] && rm "$tmp/rule$1" ;;
		*) return 1 ;;
	esac
}

[ "$(guard_state)" = unsupported ]
"$ts" enable
[ "$(guard_state)" = available ]
echo occupied > "$tmp/rule-6"
if arm; then exit 30; fi
[ ! -e "$marker" ] && "$ts" enabled || exit 31
rm "$tmp/rule-6"
arm
[ "$(saved_device)" = mobile0 ] || exit 38
[ "$(guard_state)" = armed ]
if "$ts" enabled; then exit 20; fi
uci() {
	case "$3" in
		*.enable) echo 1 ;;
		*.cn_port) echo 9090 ;;
		*.dashboard_password) echo testing ;;
		*.dns_port) echo 7874 ;;
		*.enable_redirect_dns) echo 2 ;;
		*.en_mode) echo fake-ip-tun ;;
		*.ipv6_enable) echo "${dual:-0}" ;;
		*) return 1 ;;
	esac
}
pidof() { echo 11; }
netstat() { echo 'udp 0 0 :::7874 :::* 11/clash'; }
controller() { echo "$1"; }
jsonfilter() {
	read -r request
	case "$request" in configs) echo "$mode_reply" ;; providers/rules) printf '2\n%s\n' "$count_reply" ;; esac
}
nslookup() {
	printf 'Server: dns\nAddress: 127.0.0.1#53\nName: example.org\nAddress 1: %s\n' "$answer"
}
iptables() {
	case "$*" in
		'-t mangle -S PREROUTING') echo "-A PREROUTING -j $jump" ;;
		'-t mangle -S openclash') echo '-A openclash -j MARK --set-xmark 0x162/0xffffffff' ;;
		'-t nat -S OUTPUT') echo '-A OUTPUT -p udp -m addrtype --dst-type LOCAL -m udp --dport 53 -m comment --comment DNS -j REDIRECT --to-ports 7874' ;;
	esac
}
ip6tables() { iptables "$@"; }
nft() {
	[ "$fw" = 4 ] || return 1
	case "$*" in
		'list chain inet fw4 mangle_prerouting') echo "jump $jump" ;;
		'list chain inet fw4 openclash') echo 'meta mark set 0x162' ;;
		'list chain inet fw4 nat_output') echo 'udp dport 53 redirect to :7874' ;;
	esac
}
failed() { if ready; then echo "incorrectly ready: $1"; exit 2; fi; }
mkdir -p "$tmp/net/utun"; touch "$tmp/net/utun/tun_flags"
for fw in 3 4; do
	printf 'nameserver 127.0.0.1\nnameserver ::1\n' > "$tmp/resolv.conf"
	mode_reply=direct; count_reply=4; jump=openclash; answer=198.18.0.1
	failed mode
	mode_reply=rule; count_reply=0
	failed providers
	count_reply=4; jump=openclash_dns
	failed intercept
	jump=openclash; answer=192.0.2.1
	failed fallback
	answer=198.18.0.7
	# The real ready function is sourced above. Only the wait-loop test
	# below supplies a simulated readiness sequence.
	# shellcheck disable=SC2218
	ready
	echo 'nameserver 192.0.2.10' >> "$tmp/resolv.conf"
	failed upstream
done
(
printf 'nameserver 127.0.0.1\nnameserver ::1\n' > "$tmp/resolv.conf"
nft() {
    case "$*" in
        *" mangle_prerouting") echo 'meta nfproto ipv4 counter packets 5 bytes 20 jump openclash_mangle'; echo 'meta nfproto ipv6 counter packets 4 bytes 15 jump openclash_mangle_v6' ;;
        *" openclash_mangle_v6") echo 'meta l4proto tcp tproxy ip6 to :7895 meta mark set 0x162' ;;
        *" openclash_mangle") echo 'meta mark set 0x00000162 counter packets 5 bytes 20' ;;
        *" dstnat") echo 'meta l4proto { tcp, udp } th dport 53 jump openclash_dns_redirect' ;;
        *" openclash_dns_redirect") echo 'meta l4proto { tcp, udp } th dport 53 redirect to :7874' ;;
    esac
}
failed no_local_resolver
netstat() {
	echo 'udp 0 0 :::7874 :::* 11/clash'
	echo 'udp 0 0 127.0.0.1:53 0.0.0.0:* 12/dnsmasq'
	echo 'udp 0 0 ::1:53 :::* 12/dnsmasq'
}
pidof() { if [ "$1" = dnsmasq ]; then echo 12; else echo 11; fi; }
printf 'dnsmasq\000-C\000%s\000' "$tmp/dnsmasq.conf.lab" > "$tmp/cmdline"
printf 'no-resolv\nserver=127.0.0.1#7874\nserver=192.0.2.1\n' > "$tmp/dnsmasq.conf.lab"
failed other_resolver
printf 'no-resolv\nserver=127.0.0.1#7874\n' > "$tmp/dnsmasq.conf.lab"
ready
tundev=tailscale0
failed wrong_tun
tundev=utun; dual=1
failed no_local_v6_route
local6=1
ready
)
calls=0
sleep() { :; }
ready() {
	calls=$((calls+1))
	[ ! -f "$tmp/log" ] || exit 10
	case "$calls" in 1|3) return 1 ;; esac
}
touch "$pending"
wait_ready
[ -s "$tmp/rule-4" ] && [ -s "$tmp/rule-6" ] || exit 32
dev=mobile0; rxfile="$tmp/net/mobile0/statistics/rx_packets"
if guard_tick; then exit 33; fi
[ "$(cat "$ram/paused")" = waiting ] || exit 34
rm "$pending"
resume_forward
[ "$calls" = 5 ] && [ "$(cat "$tmp/log")" = start ] || exit 11

cat > "$tmp/fake-access" <<'EOF'
#!/bin/sh
case "$1" in
	recover) echo attempt >> "$fixture/attempts" ;;
	roam) echo read >> "$fixture/local-reads" ;;
	*) exit 1 ;;
esac
EOF
chmod 755 "$tmp/fake-access"
write_tcp() {
	printf 'Tcp: a b c d e f g h i j k RetransSegs more\nTcp: 0 0 0 0 0 0 0 0 0 0 0 %s 0\n' "$1" > "$tmp/snmp"
}
printf 'MemAvailable: 24576 kB\n' > "$tmp/meminfo"
: > "$tmp/tcp6"
printf '0: 00000000:1000 03024D64:01BB 01 00000001:00000000 01:00000002 00000002\n' > "$tmp/tcp"
suspect_socket || exit 12
cp "$tmp/tcp" "$tmp/valid"
sed 's/03024D64/0100007F/' "$tmp/valid" > "$tmp/tcp"
if suspect_socket; then exit 13; fi
sed 's/03024D64/0000000000000000FFFF000003024D64/' "$tmp/valid" > "$tmp/tcp6"
suspect_socket || exit 14
ticks=0
jump=openclash; echo "nameserver 127.0.0.1" > "$tmp/resolv.conf"
start_work() {
	"$tmp/fake-access" "$1"
	if [ "$1" = recover ]; then touch "$ram/cooldown"; fi
}
sleep() {
	ticks=$((ticks + 1))
	case "$ticks" in
		1|2) write_tcp 5 ;;
		3) write_tcp 2 ;;
		4) write_tcp 3; echo 'MemAvailable: 24575 kB' > "$tmp/meminfo" ;;
		5) test ! -e "$tmp/attempts" || exit 15
		   write_tcp 4; echo 'MemAvailable: 24576 kB' > "$tmp/meminfo" ;;
		6|7) write_tcp "$ticks" ;;
		*) [ "$cooldown" -gt 0 ] || exit 21; mv "$marker" "$tmp/saved" ;;
	esac
}
observe
mv "$tmp/saved" "$marker"
[ "$(cat "$tmp/attempts")" = attempt ] || exit 16

previous= rxfile= retry=0 quiet=0
sample() {
	echo "$1" > "$tmp/net/mobile0/statistics/rx_packets"
	mobile_tick
}
sample 1; sample 1
echo 'MemAvailable: 24575 kB' > "$tmp/meminfo"
sample 2
test ! -e "$tmp/local-reads" || exit 17
echo 'MemAvailable: 24576 kB' > "$tmp/meminfo"
sample 3; sample 4; sample 5; sample 6
[ "$(cat "$tmp/local-reads")" = read ] || exit 18
sample 7; sample 7; sample 7; sample 7; sample 7
[ "$(cat "$tmp/local-reads")" = "$(printf 'read\nread')" ] || exit 19
sleep() { :; }
ready() { routing_ready && dns_ready; }
nslookup() { echo probe >> "$tmp/queries";printf 'Name: sample\nAddress: 198.18.0.5\n'; }
for fw in 3 4; do
	echo 'nameserver 127.0.0.1' > "$tmp/resolv.conf"
	jump=openclash; dev=mobile0; : > "$tmp/queries"
	guard_tick
	[ ! -s "$tmp/queries" ] || exit 22
	jump=missing
	if guard_tick; then exit 23; fi
	[ "$(cat "$ram/paused")" = routing ] && [ "$(cat "$tmp/rule-4")" = mobile0 ] && [ "$(cat "$tmp/rule-6")" = mobile0 ] || exit 24
	jump=openclash; echo 'nameserver 192.0.2.1' > "$tmp/resolv.conf"
	if guard_tick; then exit 25; fi
	[ "$(cat "$ram/paused")" = dns ] && [ ! -s "$tmp/queries" ] || exit 26
	echo 'nameserver 127.0.0.1' > "$tmp/resolv.conf"
	guard_tick
	[ ! -e "$tmp/rule-4" ] && [ ! -e "$tmp/rule-6" ] && [ ! -e "$ram/paused" ] && [ "$(wc -l <"$tmp/queries")" -eq 2 ] || exit 27
	# Recreated tunnel during low memory: never probe or clear the hold early.
	rm "$rxfile"
	if guard_tick; then exit 35; fi
	echo 0 > "$rxfile"
	echo 'MemAvailable: 24575 kB' > "$tmp/meminfo"
	if guard_tick; then exit 36; fi
	[ -s "$tmp/rule-4" ] && [ -s "$tmp/rule-6" ] || exit 37
	echo 'MemAvailable: 24576 kB' > "$tmp/meminfo"
	guard_tick
	echo existing > "$tmp/rule-4"
	if hold_forward mobile0; then exit 28; fi
	resume_forward
	[ "$(cat "$tmp/rule-4")" = existing ] || exit 29
	rm "$tmp/rule-4"
done
release
[ "$(guard_state)" = available ]

# Repeated ownership checks must not accept a broader mask, a different
# tunnel, or an unrelated policy at the same numeric priority.
(
	r='oifname "utun" ip saddr 100.64.0.0/10 meta mark & 0x0000ff00 == 0x00000400 counter packets 9 bytes 872 return comment "HNtsSource" # handle 21'
	handle() { source_handle utun 0x0000ff00 0x00000400; }
	[ "$(echo "$r" | handle)" = 21 ] || exit 41
	for change in 's/utun/wan/' 's,/10,/8,' 's/00400/00800/' 's/return/accept/' 's/HNtsSource/other/'; do
		if echo "$r" | sed "$change" | handle; then exit 42; fi
	done
	if printf '%s\n%s\n' "$r" "$r" | handle; then exit 43; fi
	r='49: from all to fd7a:115c:a1e0::/48 fwmark 0x162 lookup 52'
	echo "$r" | return_owned 0x162
	if echo "$r" | return_owned 0x163; then exit 44; fi
	if echo "$r" | sed 's,/48,/24,' | return_owned 0x162; then exit 45; fi
	if printf '%s\n49: from all lookup 100\n' "$r" | return_owned 0x162; then exit 46; fi
)
(
	echo 'system/tailscaled' > "$ram/group"
	iptables() { echo "v4 $*" >> "$tmp/redirects"; }
	ip6tables() { echo "v6 $*" >> "$tmp/redirects"; }
	dns_rules check
	[ "$(wc -l <"$tmp/redirects")" -eq 4 ]
	[ "$(grep -c ' -C OUTPUT -o lo -d .* --dport 53 -m cgroup --path system/tailscaled ' "$tmp/redirects")" -eq 4 ]
	echo '../tailscale' > "$ram/group"
	if dns_rules add; then exit 47; fi
	[ "$(wc -l <"$tmp/redirects")" -eq 4 ]
	rm "$ram/group"
)
echo 'boot guard ok'
