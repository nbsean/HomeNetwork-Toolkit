#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in data-plane check for a disposable, offline OpenWrt fw4 QEMU guest.

Never run on a real router. The guest must be discarded afterwards.
The main namespace is our router. Each of two WireGuard clients and the LAN
server has its own namespace. All coordination uses inherited pipes, so
revocation cannot disable the test's control path.
"""

from __future__ import annotations

import json
import time
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import tempfile


LAN = "172.29.217.2"
PEERS = ("10.211.243.1", "10.211.243.3")
PORT = 25749


def require(value, message):
    if not value:
        raise RuntimeError(message)


def endpoint(role, slot):
    """Keep identical descriptors and 4-tuples for the entire grant change."""
    server = role == "server"
    address = (LAN, PORT + slot)
    tcp = socket.socket()
    udp = socket.socket(type=socket.SOCK_DGRAM)
    tcp.settimeout(3)
    udp.settimeout(3)
    if server:
        tcp.bind(address)
        tcp.listen(8)
        udp.bind(address)
    else:
        udp.connect(address)
    print("ready", flush=True)
    for raw in sys.stdin:
        cmd = raw.strip()
        if cmd == "tunnel":
            # Separate from the LAN grant. This destination is synthetic and
            # reachable only through this guest's private test TUN.
            probe = socket.socket(type=socket.SOCK_DGRAM)
            probe.settimeout(3)
            probe.connect(("198.18.0.7", PORT + slot))
            probe.send(b"tunnel")
            result = "sent"
        elif cmd == "echo":
            require(probe.recv(16) == b"tunnel", "TUN echo")
            probe.close()
            result = "received"
        elif cmd == "connect":
            if server:
                tcp, _ = tcp.accept()
                tcp.settimeout(3)
                _, peer = udp.recvfrom(16)
                udp.connect(peer)
            else:
                tcp.connect(address)
                udp.send(b"init")
            result = "connected"
        elif cmd == "send":
            tcp.sendall(b"t")
            udp.send(b"u")
            result = "sent"
        elif cmd == "read":
            # Distinct payloads after the commit. A closed socket is readable
            # too, so EOF cannot count as proof of a successful transfer.
            ready = select.select([tcp, udp], [], [], 1.2)[0]
            if ready:
                require(tcp.recv(1) == b"t" and udp.recv(1) == b"u", "unexpected payload")
            result = "received" if ready else "blocked"
        elif cmd == "fresh":
            if server:
                result = "blocked"
                ready = select.select([listener, fresh_udp], [], [], 1.2)[0]
                if ready:
                    conn, _ = listener.accept()
                    with conn:
                        require(conn.recv(1) == b"n" and fresh_udp.recv(1) == b"v", "new payload")
                    result = "received"
            else:
                with socket.socket() as new, socket.socket(type=socket.SOCK_DGRAM) as probe:
                    probe.sendto(b"v", (LAN, PORT + slot + 10))
                    new.settimeout(1)
                    try:
                        new.connect((LAN, PORT + slot + 10))
                    except (TimeoutError, socket.timeout):
                        result = "blocked"
                    else:
                        new.sendall(b"n")
                        result = "connected"
        elif cmd == "listen" and server:
            listener = socket.socket()
            listener.settimeout(3)
            listener.bind((LAN, PORT + slot + 10))
            listener.listen(8)
            fresh_udp = socket.socket(type=socket.SOCK_DGRAM)
            fresh_udp.settimeout(3)
            fresh_udp.bind((LAN, PORT + slot + 10))
            result = "listening"
        else:
            raise RuntimeError("unexpected command")
        print(result, flush=True)


SETUP = r"""
set -eu
umask 077
mkdir -p /etc/openclash /etc/homenet
cat >/etc/openclash/HomeNet-v4.yaml <<'EOF'
tun:
  enable: true
  device: hntun
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/16
  listen: "0.0.0.0:7874"
EOF
ip netns add sandbox
ip link add hnlan type veth peer name netlan
ip link set netlan netns sandbox
ip link set hnlan up
if [ "$1" = veth ]; then
    ip link add hntun type veth peer name nettun
    ip link set nettun netns sandbox
    ip -n sandbox link set nettun up
fi
ip link set hntun up
ip -n sandbox link set netlan up
ip addr add 172.29.217.1/29 dev hnlan
ip -n sandbox addr add 172.29.217.2/29 dev netlan
ip -n sandbox route add 10.211.243.0/24 via 172.29.217.1
ip route add 198.18.0.0/16 dev hntun table 354
ip rule add fwmark 0x162 lookup 354 priority 1888
ip link add wgqa type wireguard
ip addr add 10.211.243.2/24 dev wgqa
for i in 1 2 3; do
    wg genkey >key$i
    wg pubkey <key$i >pub$i
done
wg set wgqa listen-port 51879 private-key key2
ip link set wgqa up
for i in 1 3; do
    ip netns add c$i
    ip link add wgc$i type wireguard
    wg set wgqa peer "$(cat pub$i)" allowed-ips 10.211.243.$i/32
    wg set wgc$i private-key key$i peer "$(cat pub2)" endpoint 127.0.0.1:51879 allowed-ips 0.0.0.0/0
    ip link set wgc$i netns c$i
    ip -n c$i addr add 10.211.243.$i/32 dev wgc$i
    ip -n c$i link set wgc$i up
    ip -n c$i route add default dev wgc$i
done
nft add chain inet fw4 openclash
nft add rule inet fw4 openclash meta mark set 0x162
"""


def open_tun():
    import fcntl
    import struct
    dev = open("/dev/net/tun", "r+b", buffering=0)
    # TUNSETIFF on the x86_64 guest, IFF_TUN | IFF_NO_PI.
    fcntl.ioctl(dev, 0x400454ca, struct.pack("16sH22x", b"hntun", 0x1001))
    return dev


def echo_tun(dev, slot):
    end = time.monotonic() + 3
    while time.monotonic() < end:
        if not select.select([dev], [], [], max(0, end - time.monotonic()))[0]:
            break
        pkt = dev.read(2048)
        if len(pkt) != 34 or pkt[0] != 0x45 or pkt[9] != 17 or pkt[28:] != b"tunnel":
            continue
        require(pkt[12:16] == socket.inet_aton(PEERS[slot]) and
                pkt[16:20] == socket.inet_aton("198.18.0.7") and
                int.from_bytes(pkt[22:24], "big") == PORT + slot, "unexpected tunnel path")
        # Swap each pair. Both the IP and UDP checksum sums are unchanged.
        reply = pkt[:12] + pkt[16:20] + pkt[12:16] + pkt[22:24] + pkt[20:22] + pkt[24:]
        require(dev.write(reply) == len(reply), "TUN return path")
        return
    raise RuntimeError("no WireGuard packet reached the test TUN")


def test(binary, real_tun):
    children = []

    def launch(ns, role, slot):
        p = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-B", os.path.abspath(__file__),
                              role, str(slot)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        children.append(p)
        require(p.stdout.readline().strip() == "ready", "endpoint startup")
        return p

    def check(p, cmd, expected):
        p.stdin.write(cmd + "\n")
        p.stdin.flush()
        require(p.stdout.readline().strip() == expected, cmd + " expected " + expected)

    def run(*args, payload=None):
        raw = json.dumps(payload).encode() if payload is not None else None
        return subprocess.check_output([binary, *args], input=raw, timeout=25)

    def grant(nets):
        run("restore")  # refresh the initially unknown WG endpoints after handshake
        version = json.loads(run("gateway", "wgqa"))["revision"]
        run("grant", payload=dict(device="wgqa", peer=PEERS[0], revision=version, lan=nets))
        run("check")

    def diagnose(slot, granted):
        policy = Path("/etc/homenet/access.json")
        before = policy.read_bytes()
        data = json.loads(run("manage", payload=dict(action="diagnose", device="wgqa", peer=PEERS[slot])))
        require(data["verified"] and data["handshake"] >= 0, "live handshake and installed rules")
        require(data["authorization"] == ("active" if granted else "none") and
                data["grants"] == int(granted) and data["paused"] == 0, "verified peer permissions")
        # The isolated fixture has real WG traffic but no Mihomo controller.
        require(data["traffic"] == data["exit"] == "unknown", "no inferred controller evidence")
        require(data["offload"] in ("unknown", "hardware", "software", "off"), "offload setting")
        require(policy.read_bytes() == before, "diagnostics must not change permissions")
        return data["offload"]

    def flow(slot, allowed, fresh_only=False):
        c, s = channels[slot]
        expected = "received" if allowed else "blocked"
        if not fresh_only:
            check(c, "send", "sent")
            check(s, "send", "sent")
            check(c, "read", expected)
            check(s, "read", expected)
        check(c, "fresh", "connected" if allowed else "blocked")
        check(s, "fresh", expected)

    def tunnel():
        if tun:
            for i, (client, _) in enumerate(channels):
                check(client, "tunnel", "sent")
                echo_tun(tun, i)
                check(client, "echo", "received")

    tun = open_tun() if real_tun else None
    try:
        with tempfile.TemporaryDirectory() as work:
            subprocess.run(["sh", "-c", SETUP, "sh", "tun" if real_tun else "veth"], cwd=work, check=True, timeout=25)
            acl = Path(work) / "acl.json"
            acl.write_text(json.dumps({k: [LAN + "/32"] for k in PEERS}))
            run("enable", "wgqa", "hnlan", str(acl))
            channels = []
            for i, ns in enumerate(("c1", "c3")):
                s = launch("sandbox", "server", i)
                c = launch(ns, "client", i)
                check(s, "listen", "listening")
                check(c, "connect", "connected")
                check(s, "connect", "connected")
                channels.append((c, s))
                flow(i, True)
            tunnel()
            grant([])
            offload = diagnose(0, False)
            diagnose(1, True)
            tunnel()
            flow(0, False)
            flow(1, True)
            grant([LAN + "/32"])
            diagnose(0, True)
            flow(0, True, fresh_only=True)
            flow(1, True)
            tunnel()
            run("disable", "wgqa")
            print(json.dumps(dict(authorized="TCP/UDP both peers",
                                  diagnostics="none / active / active, handshake, unknown traffic, policy intact",
                                  offload=offload,
                                  tunnel="6 UDP echoes via real TUN" if real_tun else "veth placeholder",
                                  revoked="established both directions and fresh blocked",
                                  other="established and fresh unaffected", restored="fresh passed")))
    finally:
        if tun:
            tun.close()
        for p in children:
            p.stdin.close()
            p.wait(timeout=5)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in ("server", "client"):
        endpoint(sys.argv[1], int(sys.argv[2]))
    elif len(sys.argv) == 3 and sys.argv[1] in ("--isolated-vm", "--isolated-vm-tun"):
        require(Path("/etc/openwrt_release").is_file() and
                re.fullmatch(r"isolated-[a-f0-9]{16}", Path("/sys/class/dmi/id/product_serial").read_text().strip()) and
                not os.path.lexists("/etc/homenet/access.json"), "disposable test VM required")
        test(str(Path(sys.argv[2]).resolve()), sys.argv[1] == "--isolated-vm-tun")
    else:
        raise SystemExit("usage: access-revoke-openwrt.py --isolated-vm[-tun] /path/to/homenet-access")
