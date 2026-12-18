# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations
# --- host runtime (v2.4.0): systemd services, pinned binaries
def unit_name(n):
    return "homenet-node-%s.service" % n["name"]


def host_bin(eng, ver):
    return "%s/%s-%s/%s" % (BIN_DIR, eng, ver, eng)


def host_machine():
    name = os.uname().machine.lower()
    return {"arm64": "aarch64", "amd64": "x86_64"}.get(name, name)


def check_machine(path, machine):
    # Reject wrong-architecture caches before touching a running service.
    # Executing "version" alone is inconclusive on hosts with binfmt emulation.
    if os.path.islink(path) or not os.path.isfile(path) or not os.access(path, os.X_OK):
        die("unusable host binary; nothing changed", 6)
    with open(path, "rb") as f:
        header = f.read(20)
    arch = {"aarch64": 183, "x86_64": 62}.get(machine)
    if (arch is None or len(header) != 20 or header[:6] != b"\x7fELF\x02\x01"
            or int.from_bytes(header[18:20], "little") != arch):
        die("host binary architecture mismatch; nothing changed", 6)


def install_bin(eng, ver):
    """Install a pinned engine only after checking the archive and executable."""
    path = host_bin(eng, ver)
    machine = host_machine()
    if os.path.lexists(path):
        if not FAKE:
            check_machine(path, machine)
        return path
    if ver != VERSIONS[eng]:
        die("%s %s is not installed and is not the pinned version; nothing changed" % (eng, ver), 4)
    src = BIN_SRC[eng].get(machine)
    if not FAKE and not src:
        die("no %s build for this machine (%s)" % (eng, machine), 10)
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o755, exist_ok=True)
    if FAKE:
        with open(ROOT + "/fake-calls.log", "a") as f:
            f.write("install %s %s\n" % (eng, ver))
        atomic_write(path, "#!/bin/sh\nexit 0\n", 0o755)
        return path
    url, want, member = src
    import tarfile
    import tempfile
    import urllib.request
    import zipfile
    with tempfile.TemporaryDirectory(dir=d) as work:
        tmp = work + "/download"
        staged = work + "/" + eng
        h = hashlib.sha256()
        try:
            with urllib.request.urlopen(url, timeout=120) as r, open(tmp, "wb") as f:
                total = 0
                while True:
                    b = r.read(1 << 16)
                    if not b:
                        break
                    total += len(b)
                    if total > 96 << 20:
                        raise OSError("too large")
                    h.update(b)
                    f.write(b)
            if h.hexdigest() != want:
                die("%s sha256 mismatch (fail closed, nothing installed)" % eng, 6)
            # Stream only the exact pinned member. No archive path is extracted.
            with open(staged, "wb") as dst:
                if url.endswith(".zip"):
                    with zipfile.ZipFile(tmp) as z, z.open(member) as source:
                        shutil.copyfileobj(source, dst, 1 << 16)
                else:
                    with tarfile.open(tmp, "r:gz") as t:
                        m = t.getmember(member)
                        if not m.isfile():
                            die("%s archive has no binary" % eng, 6)
                        with t.extractfile(m) as source:
                            shutil.copyfileobj(source, dst, 1 << 16)
            os.chmod(staged, 0o755)
            check_machine(staged, machine)
            rc, _ = run([staged, "version"])
            if rc != 0:
                die("%s %s does not run on this VPS; nothing installed" % (eng, ver), 6)
            with open(staged, "rb") as exe:
                os.fsync(exe.fileno())
            os.replace(staged, path)
            sync_dir(d)
            sync_dir(BIN_DIR)
        except (OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile) as e:
            die("%s download or installation failed (%s); nothing installed" % (eng, type(e).__name__), 6)
    say("installed", eng, ver, "sha256 verified")
    return path


def start_host(n, version=None, enable=True):
    """(re)write the node's unit for its binary version and restart it"""
    eng = ENGINE[n["proto"]]
    ver = version or n.get("bin_version") or VERSIONS[eng]
    binp = install_bin(eng, ver)
    cfg = node_dir(n) + "/config.json"
    unit = "\n".join([
        "[Unit]",
        "Description=HomeNetwork Toolkit node %s (%s)" % (n["name"], n["proto"]),
        "After=network-online.target",
        "Wants=network-online.target",
        "",
        "[Service]",
        "ExecStart=%s run -c %s" % (binp[len(ROOT):] if ROOT else binp, cfg[len(ROOT):] if ROOT else cfg),
        "Restart=on-failure",
        "RestartSec=3",
        "NoNewPrivileges=true",
        "ProtectSystem=full",
        "ProtectHome=true",
        "PrivateTmp=true",
        "LimitNOFILE=65535",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        ""])
    atomic_write(UNIT_DIR + "/" + unit_name(n), unit, 0o644, durable=True)
    sync_dir(UNIT_DIR)
    n["unit_version"] = ver      # the binary this unit references, kept until the unit is gone
    # every step must work; the caller's health check then also confirms the running binary
    steps = [["daemon-reload"]]
    if enable:
        steps.append(["enable", unit_name(n)])
    for cmd in steps + [["restart", unit_name(n)]]:
        rc, _ = run(["systemctl"] + cmd)
        if rc != 0:
            return False
    n["bin_version"] = ver
    return True


def running_bin(n):
    """the executable of the service's main process ("" when it is not running)"""
    rc, out = run(["systemctl", "show", "-p", "MainPID", unit_name(n)])
    pid = out.strip().partition("=")[2] if rc == 0 else ""
    if not pid.isdigit() or pid == "0":
        return ""
    if FAKE:
        return os.environ.get("HOMENET_NODES_FAKE_RUNNING_BIN", "") or host_bin(ENGINE[n["proto"]], n.get("bin_version", ""))
    try:
        return os.readlink("/proc/%s/exe" % pid)
    except OSError:
        return ""


def host_running_version(n, ver):
    """the service runs the binary of ver (its main process executes that file)"""
    want = host_bin(ENGINE[n["proto"]], ver)
    got = running_bin(n)
    return bool(got) and os.path.realpath(got.replace(" (deleted)", "")) == os.path.realpath(want)


def prune_bins(st):
    """Keep both the running engine and the version referenced by any unit."""
    used = set()
    for n in st["nodes"]:
        if is_host(n):
            eng = ENGINE[n["proto"]]
            for v in (n.get("bin_version", ""), n.get("unit_version", "")):
                if v:
                    used.add("%s-%s" % (eng, v))
    for f in os.listdir(UNIT_DIR) if os.path.isdir(UNIT_DIR) else []:
        if re.match(r"^homenet-node-[a-z0-9_]{1,24}\.service$", f):
            try:
                with open(UNIT_DIR + "/" + f, errors="replace") as unit:
                    m = re.search(r"/homenet-nodes/((?:xray|sing-box)-[0-9][0-9.]*)/", unit.read())
            except OSError:
                m = None
            if m:
                used.add(m.group(1))
    try:
        names = os.listdir(BIN_DIR)
    except OSError:
        return
    for d in names:
        if re.match(r"^(xray|sing-box)-[0-9][0-9.]*$", d) and d not in used:
            shutil.rmtree(BIN_DIR + "/" + d, ignore_errors=True)
