# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
# --- Docker (installed on demand: Debian / Ubuntu)
# Docker's apt signing key (https://download.docker.com/linux/{debian,ubuntu}/gpg, the same key):
# the primary key fingerprint, checked before the key goes into /etc/apt/keyrings
DOCKER_KEY_FPR = "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"


def _crc24(data):
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def openpgp_fpr(raw):
    """v4 fingerprint of the one primary key in raw (bytes): an ASCII file holding exactly one
    complete armored public key block (blank lines only around it, checksum verified when
    present) with exactly one primary key packet inside; "" for anything else. apt trusts every
    key in the file, so a second block, a second primary key or anything outside is refused."""
    try:
        text = raw.decode("ascii")
    except (UnicodeDecodeError, AttributeError):
        return ""
    lines = [ln.strip() for ln in text.splitlines()]
    while lines and lines[0] == "":
        lines.pop(0)
    while lines and lines[-1] == "":
        lines.pop()
    if len(lines) < 4 or lines[0] != "-----BEGIN PGP PUBLIC KEY BLOCK-----" or lines[-1] != "-----END PGP PUBLIC KEY BLOCK-----":
        return ""
    inner = lines[1:-1]
    if any(ln.startswith("-----") for ln in inner):
        return ""                                # a second block (or a stray armor line) inside
    i = 0
    while i < len(inner) and inner[i] != "":     # armor headers ("Version: ...") end at a blank line
        if ":" not in inner[i]:
            break
        i += 1
    if i < len(inner) and inner[i] == "":
        i += 1
    elif i != 0:
        return ""
    body, crc = inner[i:], None
    if body and body[-1].startswith("="):
        crc, body = body[-1][1:], body[:-1]
    if not body or any(not ln or ln.startswith("=") for ln in body):
        return ""
    try:
        data = base64.b64decode("".join(body), validate=True)
        if crc is not None and base64.b64decode(crc, validate=True) != _crc24(data).to_bytes(3, "big"):
            return ""
    except ValueError:
        return ""
    primaries, off = [], 0
    while off < len(data):
        b = data[off]
        if b & 0xC0 == 0xC0:                    # new packet format
            tag, o1 = b & 0x3F, data[off + 1] if off + 1 < len(data) else 255
            if o1 < 192:
                ln, hl = o1, 2
            elif o1 < 224 and off + 2 < len(data):
                ln, hl = ((o1 - 192) << 8) + data[off + 2] + 192, 3
            elif o1 == 255 and off + 6 <= len(data):
                ln, hl = int.from_bytes(data[off + 2:off + 6], "big"), 6
            else:
                return ""
        elif b & 0x80:                          # old packet format
            tag, lt = (b >> 2) & 0x0F, b & 0x03
            if lt == 3:
                return ""
            k = (1, 2, 4)[lt]
            ln, hl = int.from_bytes(data[off + 1:off + 1 + k], "big"), 1 + k
        else:
            return ""
        pkt = data[off + hl:off + hl + ln]
        if len(pkt) != ln:
            return ""
        if tag == 6:
            primaries.append(pkt)
        off += hl + ln
    if len(primaries) != 1 or not primaries[0] or primaries[0][0] != 4:
        return ""
    pk = primaries[0]
    return hashlib.sha1(b"\x99" + len(pk).to_bytes(2, "big") + pk).hexdigest().upper()


def key_file_fpr(path):
    """openpgp_fpr of a file; "" when it cannot be read"""
    try:
        with open(path, "rb") as f:
            return openpgp_fpr(f.read(1 << 20))
    except OSError:
        return ""


if os.environ.get("HOMENET_NODES_CHECK_KEY"):
    _fpr = key_file_fpr(os.environ["HOMENET_NODES_CHECK_KEY"])
    print("docker-key " + ("ok" if _fpr == DOCKER_KEY_FPR else "mismatch"))
    sys.exit(0 if _fpr == DOCKER_KEY_FPR else 10)


def ensure_docker():
    if FAKE or shutil.which("docker"):
        return
    if os.environ.get("INSTALL_DOCKER") != "1":
        die("missing_dependency docker", 10)
    osr = {}
    for line in open("/etc/os-release"):
        k, _, v = line.strip().partition("=")
        osr[k] = v.strip('"')
    dist, code = osr.get("ID", ""), osr.get("VERSION_CODENAME", "")
    if dist not in ("debian", "ubuntu") or not re.match(r"^[a-z]+$", code):
        die("missing_dependency docker", 10)
    say("installing", "docker")
    run(["apt-get", "install", "-y", "-qq", "ca-certificates", "curl"], check=True, timeout=300)
    os.makedirs("/etc/apt/keyrings", mode=0o755, exist_ok=True)
    # the key is trusted only with Docker's published fingerprint (one primary key, nothing appended)
    key = "/etc/apt/keyrings/docker.asc"
    rc, _ = run(["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--max-time", "60",
                 "https://download.docker.com/linux/%s/gpg" % dist, "-o", key + ".new"])
    if rc != 0 or key_file_fpr(key + ".new") != DOCKER_KEY_FPR:
        try:
            os.unlink(key + ".new")
        except OSError:
            pass
        die("docker_key_mismatch" if rc == 0 else "docker_key_download_failed", 10)
    os.chmod(key + ".new", 0o644)
    os.replace(key + ".new", key)
    rc, arch = run(["dpkg", "--print-architecture"])
    atomic_write("/etc/apt/sources.list.d/docker.list",
                 "deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n" % (arch.strip() or "amd64", dist, code), 0o644)
    run(["apt-get", "update", "-qq"], check=True, timeout=300)
    run(["apt-get", "install", "-y", "-qq", "docker-ce", "docker-ce-cli", "containerd.io"], check=True, timeout=600)
    run(["systemctl", "enable", "--now", "docker"])
    if not shutil.which("docker"):
        die("missing_dependency docker", 10)
    say("docker", "installed")
