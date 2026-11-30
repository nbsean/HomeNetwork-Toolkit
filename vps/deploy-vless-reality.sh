#!/bin/sh
# HomeNetwork Toolkit one-click VPS deploy: idempotent VLESS-Reality node.
#
# Pushed to the VPS by the router (`task_start_vps_deploy`, Nezha MCP
# fs.write) as /var/lib/homenet-deploy/deploy-vless-reality.sh and run by
# server.exec with a fixed command template:
#   deploy-vless-reality.sh --port P --sni S --dest H:P --node-name N \
#     --region R --vps-id ID
# It never runs on the router.
#
# What it does (every step is a no-op when nothing changed):
#   1. installs the pinned Xray release after checking the official
#      .dgst SHA2-256 of the release zip (mismatch: exit, nothing installed);
#   2. keeps (or creates once) the X25519 key pair, UUID and short id in a
#      0600 state file; the private key never leaves this host and is never
#      printed;
#   3. writes /etc/homenet-xray/vless-reality.json and the separate unit
#      homenet-xray-reality.service (a changed file keeps a .bak), restarts
#      only when one of them changed and checks the listening port;
#   4. writes the client-only export /etc/homenet-export/nodes.v1.json
#      (0600, atomic; see docs/nezha-export.md) with nodes_sha256.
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
SELF="$R/var/lib/homenet-deploy/deploy-vless-reality.sh"
STATE_DIR=${SELF%/*}
XRAY_DIR="$R/usr/local/lib/homenet-xray"
XRAY_BIN="$XRAY_DIR/xray"
CONF_DIR="$R/etc/homenet-xray"
CONF="$CONF_DIR/vless-reality.json"
UNIT_NAME="homenet-xray-reality.service"
UNIT="$R/etc/systemd/system/$UNIT_NAME"
EXPORT="$R/etc/homenet-export/nodes.v1.json"
EXPORT_DIR=${EXPORT%/*}

say() { printf 'homenet-deploy: %s\n' "$1"; }
die() { printf 'homenet-deploy: ERROR %s\n' "$1" >&2; exit 1; }

# ---- tool pre-check: first, before anything is created or installed ----
# (ss, ip and cmp are used only later; a missing one fails closed here.)
for t in sha256sum awk sed od head mktemp systemctl ss ip cmp; do
	command -v "$t" >/dev/null 2>&1 || die "missing tool: $t"
done

# ---- arguments (re-validated here; the router already checked them) ----
PORT="" SNI="" DEST="" NAME="" REGION="" VPS_ID=""
while [ $# -gt 0 ]; do
	[ $# -ge 2 ] || die "missing value for $1"
	case "$1" in
		--port) PORT=$2 ;;
		--sni) SNI=$2 ;;
		--dest) DEST=$2 ;;
		--node-name) NAME=$2 ;;
		--region) REGION=$2 ;;
		--vps-id) VPS_ID=$2 ;;
		*) die "unknown argument" ;;
	esac
	shift 2
done

is_num() { case "$1" in ''|*[!0-9]*|0*) return 1 ;; esac; [ ${#1} -le 10 ]; }
is_host() {
	case "$1" in ''|*[!A-Za-z0-9.-]*|.*|*.|*..*|-*|*-) return 1 ;; esac
	[ ${#1} -ge 3 ] && [ ${#1} -le 128 ]
}
is_num "$PORT" && { [ "$PORT" -eq 443 ] || { [ "$PORT" -ge 1024 ] && [ "$PORT" -le 65535 ]; }; } || die "invalid --port"
is_host "$SNI" || die "invalid --sni"
DEST_HOST=${DEST%:*}
DEST_PORT=${DEST##*:}
[ "$DEST_HOST:$DEST_PORT" = "$DEST" ] && is_host "$DEST_HOST" && is_num "$DEST_PORT" && [ "$DEST_PORT" -le 65535 ] || die "invalid --dest"
case "$NAME" in ''|*[!a-z0-9_]*) die "invalid --node-name" ;; esac
[ ${#NAME} -le 24 ] || die "invalid --node-name"
case "$REGION" in HK|TW|JP|SG|US|KR|GB|DE) ;; *) die "invalid --region" ;; esac
is_num "$VPS_ID" || die "invalid --vps-id"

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

# ---- 3. config + unit ----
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
CONF_CHANGED=$(install_file "$CONF.tmp" "$CONF" 600)

cat > "$UNIT.tmp" <<EOF
[Unit]
Description=HomeNetwork Toolkit VLESS-Reality (homenet-xray)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/lib/homenet-xray/xray run -config /etc/homenet-xray/vless-reality.json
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
if [ "$CONF_CHANGED" = 1 ] || [ "$UNIT_CHANGED" = 1 ] || [ "$XRAY_CHANGED" = 1 ]; then
	systemctl restart "$UNIT_NAME" || die "service restart failed"
	say "service restarted"
elif ! systemctl is-active --quiet "$UNIT_NAME"; then
	systemctl start "$UNIT_NAME" || die "service start failed"
	say "service started"
else
	say "service unchanged"
fi

listening() { ss -Hltn 2>/dev/null | awk -v p=":$PORT" '$4 ~ p"$" {f=1} END {exit !f}'; }
n=0
until listening; do
	n=$((n + 1))
	[ "$n" -le 10 ] || die "port $PORT not listening"
	sleep 1
done
say "port $PORT listening"

# ---- 4. client-only export ----
SERVER=$(ip -4 route get 192.0.2.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')
case "$SERVER" in ''|*[!0-9.]*) die "cannot determine the server address" ;; esac
# canonical nodes JSON: keys in byte order, compact (docs/nezha-export.md section 3)
NODES=$(printf '[{"fingerprint":"chrome","flow":"xtls-rprx-vision","name":"%s","port":"%s","protocol":"vless-reality","public_key":"%s","region":"%s","server":"%s","short_id":"%s","sni":"%s","uuid":"%s"}]' \
	"$NAME" "$PORT" "$PUB" "$REGION" "$SERVER" "$SID" "$SNI" "$UUID")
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
