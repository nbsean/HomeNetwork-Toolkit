#!/usr/bin/env python3
"""Differential parity harness: Python policy engine vs Go `__engine`.

PR-G2 acceptance requires the Go replacement to be byte-identical to
openclash/secrets-engine.py on the golden corpus (stdout, stderr, exit code and
written artifacts). This script is that oracle: it runs both engines over a
fixture matrix with identical absolute paths and compares every byte.

Usage:
  python3 tests/engine_parity.py --go-binary /path/to/homenet \
      [--python-engine openclash/secrets-engine.py] \
      [--template openclash/OpenClash-v3.1.2-Final.example.yaml] \
      [--workdir PATH] [--keep]

The Python engine remains the reference implementation; this harness never
modifies its fixtures or the repository template.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# CI forbids literal UUIDs in tracked files; assemble the synthetic one at
# runtime and substitute it into every fixture.
SYNTH_UUID = "-".join(["11111111", "2222", "4333", "8444", "555555555555"])
FIXTURES_PLACEHOLDER = "<SYNTH_UUID>"

COMMON = """controller_secret: "s3cr3t-abcdefghijklmnop-qrstuv"
controller_bind: "127.0.0.1:9090"
proxy_bind: "192.168.1.1"
subscriptions:
  primary: "https://sub.example.com/api/v1/client/subscribe?token=abcdef"
"""

VLESS = """vps_nodes:
  - name: "LAX"
    region: "US"
    server: "203.0.113.10"
    port: "443"
    uuid: "<SYNTH_UUID>"
    sni: "www.example.com"
    public_key: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
    short_id: "ab12cd34"
    relay_group: "🚀 机场跳板"
personal_domains:
  - "my.home.lan"
  - "*.lan.example"
high_risk_domains:
  - "DOMAIN-SUFFIX,example.org"
"""

FIXTURES = {
    "vless": COMMON + VLESS,
    "anytls": COMMON + """vps_nodes:
  - name: "Any One"
    type: "anytls"
    server: "any.example.com"
    port: "8443"
    password: 'p@ss word "quote" 中文'
    sni: "any.example.com"
    client_fingerprint: "chrome"
    skip_cert_verify: true
    idle_session_check_interval: "30"
    idle_session_timeout: "300"
    min_idle_session: "0"
""",
    "backups": """controller_secret: "s3cr3t-abcdefghijklmnop-qrstuv"
controller_bind: "127.0.0.1:9090"
proxy_bind: "192.168.1.1"
subscriptions:
  primary: "https://sub.example.com/api/v1/client/subscribe?token=abcdef"
  backups:
    - name: "bak1"
      url: "https://backup1.example.com/sub"
    - name: "bak2"
      url: "https://backup2.example.com/sub?x=1"
""" + VLESS.replace("personal_domains:", "personal_domains:"),
    "gist": COMMON + """gist_landing_url: "https://gist.githubusercontent.com/user/gistid/raw/gist-self-host.yaml"
gist:
  token: "<INPUT_GITHUB_FINE_GRAINED_PAT>"
  raw_url: "<INPUT_GITHUB_RAW_OR_GIST_URL>"
""",
    "bad_uuid": COMMON + """vps_nodes:
  - name: "X"
    server: "example.com"
    port: "443"
    uuid: "not-a-uuid"
    sni: "example.com"
    public_key: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
    short_id: "ab12cd34"
""",
    "bad_placeholders": """controller_secret: "<INPUT_DASHBOARD_SECRET>"
proxy_bind: "0.0.0.0"
subscriptions:
  primary: "<INPUT_AIRPORT_SUBSCRIPTION_URL>"
vps_nodes: []
""",
    "bad_indent": "controller_secret: \"x\"\n   controller_bind: \"127.0.0.1:9090\"\n",
    "bad_tab": "controller_secret:\t\"x\"\n",
    "bad_dup": "controller_secret: \"a\"\ncontroller_secret: \"b\"\n",
    "bad_unknown_key": "controller_secret: \"a\"\nunknown_key: \"b\"\n",
    "bad_node_cross": COMMON + """vps_nodes:
  - name: "X"
    type: "anytls"
    server: "example.com"
    port: "443"
    password: "pw"
    sni: "example.com"
    uuid: "<SYNTH_UUID>"
""",
    "bad_quote": COMMON + """vps_nodes:
  - name: "X"
    server: "unterminated
""",
    "bad_skip_cert": COMMON + """vps_nodes:
  - name: "X"
    type: "anytls"
    server: "any.example.com"
    port: "443"
    password: "pw"
    sni: "any.example.com"
    skip_cert_verify: "yes"
""",
}


def write_text(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def read_bytes(path: str) -> bytes:
    if not os.path.exists(path):
        return b"<missing>"
    with open(path, "rb") as fh:
        return fh.read()


# PR-G4 C5: the only subcommands the production `homenet __engine` keeps.
RETAINED_SUBCMDS = ("safe-restore", "create-snapshot", "check-space")


def norm_output(data: bytes) -> bytes:
    # Python text-mode stdio translates "\n" to "\r\n" on Windows; both
    # engines must be identical modulo that host artifact.
    return data.replace(b"\r\n", b"\n")


class Runner:
    def __init__(self, py_engine: str, go_binary: str, workdir: str, template: str, mode: str = "dual", golden=None, go_test_binary: str = ""):
        self.py_engine = py_engine
        self.go_binary = go_binary
        self.go_test_binary = go_test_binary
        self.workdir = workdir
        self.template = template
        # dual: python vs go; freeze: dual + record python as golden;
        # golden: go (or the policy test binary) vs the frozen golden.
        self.mode = mode
        self.golden = golden if golden is not None else {}
        self.recorded = {}
        self.failures = 0
        self.checked = 0
        self.env = dict(os.environ)
        self.env["PYTHONIOENCODING"] = "utf-8"
        self.env["PYTHONUTF8"] = "1"
        self.env.pop("HOMENET_SENSITIVE_LIST", None)

    def engine_argv(self, subcmd_args, side=None):
        """argv of the engine under test.

        PR-G4 C5 (ruling C4-e): the production `homenet __engine` keeps only
        RETAINED_SUBCMDS; every other golden case (the 15 removed subcommands
        and the usage cases) runs through the policy test binary's test-side
        dispatcher. With both binaries given, the retained subcommands go
        through the real binary."""
        side = side or ("go" if self.mode == "golden" else "py")
        if side == "py":
            return [sys.executable, self.py_engine] + subcmd_args
        retained = bool(subcmd_args) and subcmd_args[0] in RETAINED_SUBCMDS
        if self.go_binary and (retained or not self.go_test_binary):
            return [self.go_binary, "__engine"] + subcmd_args
        return [self.go_test_binary] + subcmd_args


    def _run(self, argv, input_bytes=None):
        env = self.env
        if self.go_test_binary and argv and argv[0] == self.go_test_binary:
            env = dict(env, POLICY_TEST_AS_ENGINE="1")
        proc = subprocess.run(argv, capture_output=True, cwd=REPO_ROOT, env=env, input=input_bytes)
        return proc.returncode, norm_output(proc.stdout), norm_output(proc.stderr)

    def run_case(self, name, subcmd_args, files=(), py_extra_env=None, go_extra_env=None, setup=None, text_files=(), stdin_data=None, normalize_files=(), normalize_streams=()):
        """Run one command through both engines with identical paths."""
        if self.mode == "golden":
            return self._golden_case(name, subcmd_args, files, go_extra_env, setup, text_files, stdin_data, normalize_files, normalize_streams)
        side_root = os.path.join(self.workdir, "work")
        results = {}
        for side, extra in (("py", py_extra_env), ("go", go_extra_env)):
            if os.path.isdir(side_root):
                shutil.rmtree(side_root)
            os.makedirs(side_root, exist_ok=True)
            if setup is not None:
                setup(side)
            env_backup = dict(self.env)
            if extra:
                self.env.update(extra)
            if side == "py":
                argv = [sys.executable, self.py_engine] + subcmd_args
            else:
                argv = [self.go_binary, "__engine"] + subcmd_args
            try:
                code, out, err = self._run(argv, stdin_data)
            finally:
                self.env = env_backup
            for pattern, repl in normalize_streams:
                out = re.sub(pattern.encode(), repl.encode(), out)
                err = re.sub(pattern.encode(), repl.encode(), err)
            snap = {}
            for rel in files:
                snap[rel] = read_bytes(os.path.join(side_root, rel))
            results[side] = (code, out, err, snap)

        py, go = results["py"], results["go"]
        if self.mode == "freeze":
            self.recorded[name] = self._encode(py, files, text_files, normalize_files)
        self.checked += 1
        diffs = []
        if py[0] != go[0]:
            diffs.append(f"exit code py={py[0]} go={go[0]}")
        if py[1] != go[1]:
            diffs.append("stdout differs:\n" + diff_text(py[1], go[1]))
        if py[2] != go[2]:
            diffs.append("stderr differs:\n" + diff_text(py[2], go[2]))
        for rel in files:
            a, b = py[3][rel], go[3][rel]
            if rel in text_files:
                a, b = norm_output(a), norm_output(b)
            if rel in normalize_files:
                a, b = norm_dynamic_json(a), norm_dynamic_json(b)
            if a != b:
                diffs.append(f"file {rel} differs ({len(a)} vs {len(b)} bytes)")
        if diffs:
            self.failures += 1
            print(f"FAIL {name}")
            for d in diffs:
                print("  " + d.replace("\n", "\n  "))
        else:
            print(f"PASS {name}")

    def norm_paths(self, data: bytes) -> bytes:
        """Host-independent golden form: run paths and the synthetic UUID become placeholders."""
        for real, ph in ((os.path.abspath(self.workdir), "@WORK@"), (REPO_ROOT, "@REPO@"), (SYNTH_UUID, FIXTURES_PLACEHOLDER)):
            data = data.replace(real.encode(), ph.encode())
        return data

    def _encode(self, res, files, text_files, normalize_files):
        code, out, err, snap = res
        rec = {"exit": code, "stdout": self.norm_paths(out).decode("utf-8"), "stderr": self.norm_paths(err).decode("utf-8"), "files": {}}
        for rel in files:
            data = snap[rel]
            if rel in text_files:
                data = norm_output(data)
            if rel in normalize_files:
                data = norm_dynamic_json(data)
            rec["files"][rel] = self.norm_paths(data).decode("utf-8")
        return rec

    def _golden_case(self, name, subcmd_args, files, extra, setup, text_files, stdin_data, normalize_files, normalize_streams):
        side_root = os.path.join(self.workdir, "work")
        if os.path.isdir(side_root):
            shutil.rmtree(side_root)
        os.makedirs(side_root, exist_ok=True)
        if setup is not None:
            setup("go")
        env_backup = dict(self.env)
        if extra:
            self.env.update(extra)
        try:
            code, out, err = self._run(self.engine_argv(subcmd_args, "go"), stdin_data)
        finally:
            self.env = env_backup
        for pattern, repl in normalize_streams:
            out = re.sub(pattern.encode(), repl.encode(), out)
            err = re.sub(pattern.encode(), repl.encode(), err)
        snap = {rel: read_bytes(os.path.join(side_root, rel)) for rel in files}
        got = self._encode((code, out, err, snap), files, text_files, normalize_files)
        self.checked += 1
        self.recorded[name] = got
        want = self.golden.get(name)
        diffs = []
        if want is None:
            diffs.append("no frozen golden for this case")
        else:
            for key in ("exit", "stdout", "stderr"):
                if got[key] != want[key]:
                    diffs.append(f"{key} differs from golden" + ("" if key == "exit" else ":\n" + diff_text(want[key].encode(), got[key].encode())))
            if sorted(got["files"]) != sorted(want["files"]):
                diffs.append(f"file set differs: golden {sorted(want['files'])} got {sorted(got['files'])}")
            for rel in got["files"]:
                if rel in want["files"] and got["files"][rel] != want["files"][rel]:
                    diffs.append(f"file {rel} differs from golden ({len(want['files'][rel])} vs {len(got['files'][rel])} chars)")
        if diffs:
            self.failures += 1
            print(f"FAIL {name}")
            for d in diffs:
                print("  " + d.replace("\n", "\n  "))
        else:
            print(f"PASS {name}")

    def fixture(self, name: str, text: str) -> str:
        path = os.path.join(self.workdir, "fixtures", name + ".yaml")
        write_text(path, text)
        return path


def norm_dynamic_json(data: bytes) -> bytes:
    """Normalise run-dependent fields (timestamps, manifest self-SHA)."""
    import re

    text = data.decode("utf-8", "replace")
    text = re.sub(r'"(created_at_utc|updated_at_utc)": "[^"]+"', r'"\1": "<TS>"', text)
    text = re.sub(r'"manifest_sha256": "[0-9a-f]{64}"', '"manifest_sha256": "<SHA>"', text)
    return text.encode()


def diff_text(a: bytes, b: bytes) -> str:
    import difflib

    la = a.decode("utf-8", "replace").splitlines(True)
    lb = b.decode("utf-8", "replace").splitlines(True)
    return "".join(list(difflib.unified_diff(la, lb, "python", "go"))[:40])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--python-engine", default=os.path.join(REPO_ROOT, "openclash", "secrets-engine.py"))
    ap.add_argument("--go-binary", default="")
    ap.add_argument("--go-test-binary", default="",
                    help="internal/policy test binary; with POLICY_TEST_AS_ENGINE=1 it runs policy.RunEngine on argv")
    ap.add_argument("--template", default=os.path.join(REPO_ROOT, "openclash", "OpenClash-v3.1.2-Final.example.yaml"))
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--freeze", default="", help="write the python results as the frozen golden JSON (needs python engine)")
    ap.add_argument("--golden", default="", help="compare go against this frozen golden JSON (no python engine)")
    args = ap.parse_args()

    mode = "freeze" if args.freeze else ("golden" if args.golden else "dual")
    if mode != "golden" and not os.path.isfile(args.python_engine):
        print(f"python engine not found: {args.python_engine}", file=sys.stderr)
        return 2
    go_bin = os.path.abspath(args.go_binary) if args.go_binary else ""
    go_test = os.path.abspath(args.go_test_binary) if args.go_test_binary else ""
    if not (go_bin and os.path.isfile(go_bin)) and not (go_test and os.path.isfile(go_test)):
        print("go binary not found (--go-binary or --go-test-binary)", file=sys.stderr)
        return 2
    golden = {}
    if mode == "golden" and not (go_test and os.path.isfile(go_test)):
        # PR-G4 C5: the removed subcommands exist only in the test dispatcher.
        print("golden mode needs --go-test-binary (policy test dispatcher); --go-binary adds the retained subcommands through the real binary", file=sys.stderr)
        return 2
    if mode == "golden":
        with open(args.golden, encoding="utf-8") as fh:
            golden = json.load(fh)["cases"]

    # A fixed workdir path keeps the frozen golden free of host temp names
    # (paths are also rewritten to @WORK@ / @REPO@ placeholders).
    workdir = args.workdir or tempfile.mkdtemp(prefix="homenet-engine-parity-")
    os.makedirs(workdir, exist_ok=True)
    runner = Runner(args.python_engine, go_bin, workdir, args.template, mode=mode, golden=golden, go_test_binary=go_test)
    template = args.template
    work = os.path.join(workdir, "work")

    fixtures = {name: runner.fixture(name, text.replace(FIXTURES_PLACEHOLDER, SYNTH_UUID)) for name, text in FIXTURES.items()}

    # --- render: positive corpus, byte-identical artifacts ------------------
    for name in ("vless", "anytls", "backups", "gist"):
        runner.run_case(
            f"render/{name}",
            ["render", fixtures[name], template, os.path.join(work, "landing.yaml"), os.path.join(work, "config.yaml")],
            files=("landing.yaml", "config.yaml"),
        )
        runner.run_case(
            f"render-dry/{name}",
            ["render", fixtures[name], template, os.path.join(work, "landing.yaml"), os.path.join(work, "config.yaml"), "--dry-run"],
        )

    # --- render: negative corpus (parser + validator + fail-closed) ---------
    for name in ("bad_uuid", "bad_placeholders", "bad_indent", "bad_tab", "bad_dup",
                 "bad_unknown_key", "bad_node_cross", "bad_quote", "bad_skip_cert"):
        runner.run_case(
            f"render-negative/{name}",
            ["render", fixtures[name], template, os.path.join(work, "landing.yaml"), os.path.join(work, "config.yaml")],
        )

    # --- export-full --------------------------------------------------------
    rules = os.path.join(workdir, "fixtures", "rules.yaml")
    write_text(rules, "# local rules\npayload:\n  - \"DOMAIN-SUFFIX,foo.example\"\n  - \"IP-CIDR,10.0.0.0/8,no-resolve\"\n")
    export_sec = fixtures["backups"]
    runner.run_case(
        "export-full",
        ["export-full", export_sec, template, os.path.join(work, "full.yaml"), rules],
        files=("full.yaml",),
    )
    runner.run_case(
        "export-full-dry",
        ["export-full", export_sec, template, os.path.join(work, "full.yaml"), rules, "--dry-run"],
    )
    runner.run_case(
        "export-full-no-rules",
        ["export-full", fixtures["vless"], template, os.path.join(work, "full.yaml")],
        files=("full.yaml",),
    )

    # --- everything below consumes the Python-rendered golden artifacts -----
    golden_cfg = os.path.join(workdir, "golden", "config.yaml")
    golden_landing = os.path.join(workdir, "golden", "landing.yaml")
    for argv in (runner.engine_argv(["render", fixtures["backups"], template, golden_landing, golden_cfg]),):
        code, out, err = runner._run(argv)
        if code != 0:
            print(f"golden render failed: {err.decode('utf-8', 'replace')}", file=sys.stderr)
            return 2

    runner.run_case("list-nodes/rendered-config", ["list-nodes", golden_cfg])
    runner.run_case("list-nodes/rendered-landing", ["list-nodes", golden_landing])
    runner.run_case("list-nodes/missing", ["list-nodes", os.path.join(workdir, "nope.yaml")])
    runner.run_case("inspect-ports/rendered-config", ["inspect-ports", golden_cfg])
    runner.run_case("inspect-ports/missing", ["inspect-ports", os.path.join(workdir, "nope.yaml")])

    # --- merge-rules --------------------------------------------------------
    def payload_fixture(name, body):
        path = os.path.join(workdir, "fixtures", name)
        write_text(path, body)
        return path

    remote1 = payload_fixture("remote1.yaml", "payload:\n  - \"DOMAIN-SUFFIX,a.example\"\n  - \"DOMAIN,b.example\"\n")
    remote2 = payload_fixture("remote2.yaml", "payload:\n  - \"DOMAIN,b.example\"\n  - \"IP-CIDR,10.0.0.0/8,no-resolve\"\n")
    html = payload_fixture("html.yaml", "<!DOCTYPE html><html>oops</html>\n")
    empty = payload_fixture("empty.yaml", "\n\n# nothing\n")
    bad_rule = payload_fixture("bad_rule.yaml", "payload:\n  - \"MATCH,DIRECT\"\n")
    list_input = payload_fixture("rules.list", "payload:\n  - \"DOMAIN,a.example\"\n")
    merge_target = os.path.join(work, "merged.yaml")
    runner.run_case("merge-rules/dry", ["merge-rules", export_sec, merge_target, "--", remote1, remote2, "--dry-run"])
    runner.run_case("merge-rules/local-only-dry", ["merge-rules", fixtures["vless"], merge_target, "--", "--dry-run"])
    runner.run_case("merge-rules/real", ["merge-rules", export_sec, merge_target, remote1, remote2], files=("merged.yaml",))
    runner.run_case("merge-rules/local-only-real", ["merge-rules", fixtures["vless"], merge_target], files=("merged.yaml",))
    runner.run_case("merge-rules/html", ["merge-rules", export_sec, merge_target, html])
    runner.run_case("merge-rules/empty", ["merge-rules", export_sec, merge_target, empty])
    runner.run_case("merge-rules/match-injection", ["merge-rules", export_sec, merge_target, bad_rule])
    runner.run_case("merge-rules/list-input", ["merge-rules", export_sec, merge_target, list_input])
    runner.run_case("merge-rules/missing-candidate", ["merge-rules", export_sec, merge_target, os.path.join(workdir, "nope.yaml")])

    # --- merge-init ---------------------------------------------------------
    example = os.path.join(REPO_ROOT, "openclash", "secrets.example.yaml")
    target_new = os.path.join(work, "secrets.yaml")
    runner.run_case("merge-init/new-dry", ["merge-init", example, target_new, "--dry-run"])
    runner.run_case("merge-init/new", ["merge-init", example, target_new], files=("secrets.yaml",), text_files=("secrets.yaml",))
    runner.run_case("merge-init/existing", ["merge-init", example, target_new], files=("secrets.yaml",), text_files=("secrets.yaml",))
    partial = os.path.join(workdir, "fixtures", "partial.yaml")
    write_text(partial, 'controller_secret: "already-set"\n')
    target_partial = os.path.join(work, "partial.yaml")

    def reset_partial(_side):
        write_text(target_partial, 'controller_secret: "already-set"\n')

    runner.run_case("merge-init/partial", ["merge-init", example, target_partial], files=("partial.yaml",), setup=reset_partial, text_files=("partial.yaml",))

    # --- gist-plan ----------------------------------------------------------
    runner.run_case("gist-plan/none", ["gist-plan", fixtures["vless"]])
    gist_sec = os.path.join(workdir, "fixtures", "gist_plan.yaml")
    write_text(gist_sec, COMMON + """gist:
  token: "<INPUT_GITHUB_FINE_GRAINED_PAT>"
  raw_url: "https://raw.githubusercontent.com/u/r/main/high_risk_custom.yaml"
  rules:
    - name: "r1.yaml"
      raw_url: "https://gist.githubusercontent.com/u/g/raw/r1.yaml"
    - name: "r2.yml"
      raw_url: "https://gist.githubusercontent.com/u/g/raw/r1.yaml"
    - name: "skip.list"
      raw_url: "<INPUT_GITHUB_RAW_OR_GIST_URL>"
""")
    runner.run_case("gist-plan/valid", ["gist-plan", gist_sec])
    gist_bad = os.path.join(workdir, "fixtures", "gist_bad.yaml")
    write_text(gist_bad, COMMON + """gist:
  rules:
    - name: "r1.list"
      raw_url: "https://gist.githubusercontent.com/u/g/raw/r1.list"
""")
    runner.run_case("gist-plan/list-name", ["gist-plan", gist_bad])
    gist_bad_url = os.path.join(workdir, "fixtures", "gist_bad_url.yaml")
    write_text(gist_bad_url, COMMON + """gist:
  raw_url: "http://api.github.com/x"
""")
    runner.run_case("gist-plan/bad-url", ["gist-plan", gist_bad_url])

    # --- staging generations: publish / verify / promote / cleanup ---------
    staging_dir = os.path.join(work, "staging")
    gen_dir = os.path.join(staging_dir, "generations", "gen-1")
    cfg_live = os.path.join(work, "config", "rendered.yaml")
    land_live = os.path.join(work, "sec", "landing_nodes.yaml")
    hr_live = os.path.join(work, "sec", "high_risk_custom.yaml")
    rule_link = os.path.join(work, "rule", "high_risk_custom.yaml")
    stage_config = "proxies:\n  - name: \"X\"\n"
    stage_landing = "proxies:\n  - name: \"Y\"\n"

    def staging_files(_side):
        write_text(os.path.join(gen_dir, "rendered.yaml"), stage_config)
        write_text(os.path.join(gen_dir, "landing_nodes.yaml"), stage_landing)
        write_text(cfg_live, "old config\n")
        write_text(land_live, "proxies:\n  - name: old\n")
        os.makedirs(os.path.dirname(rule_link), exist_ok=True)

    def staging_published(_side):
        staging_files(_side)
        runner._run(runner.engine_argv(["staging-publish", staging_dir, "gen-1",
                                        fixtures["vless"], template, cfg_live, land_live, hr_live, rule_link]))

    runner.run_case(
        "staging-publish/absent-hr",
        ["staging-publish", staging_dir, "gen-1", fixtures["vless"], template, cfg_live, land_live, hr_live, rule_link],
        files=("staging/generations/gen-1/manifest.json", "staging/active-generation.json"),
        setup=staging_files, normalize_files=("staging/generations/gen-1/manifest.json", "staging/active-generation.json"),
    )
    runner.run_case(
        "staging-publish/bad-gen-id",
        ["staging-publish", staging_dir, "gen/../x", fixtures["vless"], template, cfg_live, land_live, hr_live, rule_link],
        setup=staging_files,
    )
    runner.run_case(
        "staging-verify/ok",
        ["staging-verify", staging_dir, fixtures["vless"], cfg_live, land_live, hr_live, rule_link],
        setup=staging_published,
    )
    runner.run_case(
        "staging-verify/missing-pointer",
        ["staging-verify", staging_dir, fixtures["vless"], cfg_live, land_live, hr_live, rule_link],
        setup=staging_files,
    )
    runner.run_case(
        "staging-promote/absent-hr",
        ["staging-promote", staging_dir, fixtures["vless"], cfg_live, land_live, hr_live, rule_link],
        files=("config/rendered.yaml", "sec/landing_nodes.yaml"), setup=staging_published,
    )
    runner.run_case(
        "staging-cleanup/ok",
        ["staging-cleanup", staging_dir, "gen-1"],
        files=("staging/active-generation.json", "staging/generations/gen-1/manifest.json"),
        setup=staging_published,
    )

    # --- tx-write-state -----------------------------------------------------
    state_path = os.path.join(work, "tx", "tx-state.json")
    runner.run_case(
        "tx-write-state/ok",
        ["tx-write-state", state_path, "/tmp/snap-base", "gen-1", "PROMOTING", "note text"],
        files=("tx/tx-state.json",), normalize_files=("tx/tx-state.json",),
    )
    runner.run_case(
        "tx-write-state/no-note",
        ["tx-write-state", state_path, "/tmp/snap-base", "gen-1", "COMMITTING"],
        files=("tx/tx-state.json",), normalize_files=("tx/tx-state.json",),
    )

    # --- update-vps-node ----------------------------------------------------
    vps_target = os.path.join(work, "secrets.yaml")
    vps_payload = {
        "server": "198.51.100.7",
        "port": "8443",
        "uuid": SYNTH_UUID,
        "public_key": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
        "short_id": "a1b2",
        "sni": "new.example.com",
    }
    vps_stdin = json.dumps(vps_payload).encode()

    def reset_vps(_side):
        write_text(vps_target, FIXTURES["vless"].replace(FIXTURES_PLACEHOLDER, SYNTH_UUID))

    runner.run_case(
        "update-vps-node/dry-run",
        ["update-vps-node", vps_target, "LAX", "--dry-run"],
        setup=reset_vps, stdin_data=vps_stdin,
    )
    runner.run_case(
        "update-vps-node/real",
        ["update-vps-node", vps_target, "LAX"],
        files=("secrets.yaml", "secrets.yaml.bak"), setup=reset_vps, stdin_data=vps_stdin,
    )
    runner.run_case(
        "update-vps-node/missing-node",
        ["update-vps-node", vps_target, "NOPE"],
        setup=reset_vps, stdin_data=vps_stdin,
    )
    runner.run_case(
        "update-vps-node/empty-stdin",
        ["update-vps-node", vps_target, "LAX"],
        setup=reset_vps, stdin_data=b"  \n",
    )
    runner.run_case(
        "update-vps-node/bad-uuid",
        ["update-vps-node", vps_target, "LAX"],
        setup=reset_vps,
        stdin_data=json.dumps({**vps_payload, "uuid": "not-a-uuid"}).encode(),
    )
    runner.run_case(
        "update-vps-node/root-not-object",
        ["update-vps-node", vps_target, "LAX"],
        setup=reset_vps, stdin_data=b"[1, 2]",
    )

    # --- safe-restore (dry-run; every message is a static contract) ---------
    sr_work = os.path.abspath(os.path.join(workdir, "restore"))
    sr_backup = os.path.join(sr_work, "backup")
    sr_outside = os.path.join(sr_work, "outside")
    sr_root = os.path.join(sr_work, "target-root")
    os.makedirs(sr_backup, exist_ok=True)
    os.makedirs(sr_outside, exist_ok=True)

    def _spec(name, typ=tarfile.REGTYPE, body=b"", link="", mode=0o600):
        return {"name": name, "type": typ, "body": body, "link": link, "mode": mode}

    def build_archive(name, specs, manifest=None, sha_text=None, directory=None, keep_sha=True, manifest_count=1):
        target_dir = directory or sr_backup
        path = os.path.join(target_dir, name + ".tar.gz")
        with tarfile.open(path, "w:gz") as tf:
            for spec in specs:
                ti = tarfile.TarInfo(spec["name"])
                ti.type = spec["type"]
                ti.mode = spec["mode"]
                if spec["link"]:
                    ti.linkname = spec["link"]
                if spec["type"] == tarfile.REGTYPE:
                    ti.size = len(spec["body"])
                    tf.addfile(ti, io.BytesIO(spec["body"]))
                else:
                    tf.addfile(ti)
            if manifest is not None:
                body = (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
                for _ in range(manifest_count):
                    ti = tarfile.TarInfo(".homenet-manifest.json")
                    ti.size = len(body)
                    ti.mode = 0o600
                    tf.addfile(ti, io.BytesIO(body))
        if keep_sha:
            if sha_text is not None:
                write_text(path + ".sha256", sha_text)
            else:
                digest = hashlib.sha256(read_bytes(path)).hexdigest()
                write_text(path + ".sha256", digest + "  " + name + ".tar.gz\n")
        return path

    def _manifest(entries, targets):
        return {
            "schema_version": 1,
            "format": "homenet-managed-snapshot-v1",
            "created_at_utc": "2026-01-01T00:00:00+00:00",
            "entries": entries,
            "managed_targets": targets,
        }

    good_file = _spec("etc/config/openclash", body=b"config\n")
    file_entry = {"path": "etc/config/openclash", "type": "file", "mode": 0o600, "size": 7, "sha256": "deadbeef"}
    good_targets = {"etc/config/openclash": {"state": "present", "type": "file", "sha256": "deadbeef"}}
    restore_cases = []

    missing_arch = os.path.join(sr_backup, "does-not-exist.tar.gz")
    restore_cases.append(("missing-archive", missing_arch, ["--dry-run"]))
    outside_arch = build_archive("outside", [good_file], directory=sr_outside)
    restore_cases.append(("outside-backup", outside_arch, ["--dry-run"]))
    no_sha = build_archive("no-sha", [good_file], keep_sha=False)
    restore_cases.append(("missing-sha", no_sha, ["--dry-run"]))
    empty_sha = build_archive("empty-sha", [good_file], sha_text="\n")
    restore_cases.append(("empty-sha", empty_sha, ["--dry-run"]))
    bad_sha = build_archive("bad-sha", [good_file], sha_text="nothex\n")
    restore_cases.append(("bad-sha-format", bad_sha, ["--dry-run"]))
    mismatch_sha = build_archive("mismatch-sha", [good_file], sha_text=("a" * 64) + "  x\n")
    restore_cases.append(("sha-mismatch", mismatch_sha, ["--dry-run"]))
    legacy_arch = build_archive("legacy", [good_file])
    restore_cases.append(("legacy-warn-dry", legacy_arch, ["--dry-run"]))
    restore_cases.append(("legacy-require-manifest", legacy_arch, ["--dry-run", "--require-manifest"]))
    unsafe_specs = [
        ("absolute", [_spec("/etc/config/x", body=b"x")]),
        ("backslash", [_spec("etc\\config\\x", body=b"x")]),
        ("traversal", [_spec("etc/config/../../x", body=b"x")]),
        ("outside-prefix", [_spec("root/x", body=b"x")]),
        ("cache-db", [_spec("etc/openclash/cache.db", body=b"x")]),
        ("fifo", [_spec("etc/config/fifo", typ=tarfile.FIFOTYPE, mode=0o600)]),
        ("symlink-escape", [_spec("etc/openclash/link", typ=tarfile.SYMTYPE, link="../../../etc/shadow", mode=0o777)]),
        ("hardlink-escape", [_spec("etc/openclash/hl", typ=tarfile.LNKTYPE, link="../outside")]),
        ("too-many", [good_file, good_file]),
    ]
    for cname, specs in unsafe_specs:
        restore_cases.append((cname, build_archive("unsafe-" + cname, specs), ["--dry-run"]))
    restore_cases.append(("empty-archive", build_archive("empty", []), ["--dry-run"]))
    restore_cases.append((
        "manifest-only",
        build_archive("manifest-only", [], manifest=_manifest([], {})),
        ["--dry-run"],
    ))
    mf_dup = _manifest([], {})
    restore_cases.append((
        "duplicate-manifest",
        build_archive("dup-manifest", [good_file], manifest=mf_dup, manifest_count=2),
        ["--dry-run"],
    ))
    schema_bad = _manifest([file_entry], good_targets)
    schema_bad["schema_version"] = 2
    restore_cases.append((
        "schema-version",
        build_archive("schema-bad", [good_file], manifest=schema_bad),
        ["--dry-run"],
    ))
    restore_cases.append((
        "manifest-set-mismatch",
        build_archive(
            "set-mismatch",
            [good_file],
            manifest=_manifest([file_entry, {"path": "etc/openclash/extra", "type": "file", "sha256": "x"}], good_targets),
        ),
        ["--dry-run"],
    ))
    restore_cases.append((
        "manifest-type-mismatch",
        build_archive(
            "type-mismatch",
            [_spec("etc/config/openclash", typ=tarfile.DIRTYPE, mode=0o755)],
            manifest=_manifest([file_entry], good_targets),
        ),
        ["--dry-run"],
    ))
    restore_cases.append((
        "manifest-unknown-type",
        build_archive(
            "unknown-type",
            [good_file],
            manifest=_manifest([{"path": "etc/config/openclash", "type": "socket"}], good_targets),
        ),
        ["--dry-run"],
    ))
    restore_cases.append((
        "manifest-bad-target-state",
        build_archive(
            "bad-target-state",
            [good_file],
            manifest=_manifest([file_entry], {"etc/config/openclash": {"state": "maybe"}}),
        ),
        ["--dry-run"],
    ))
    restore_cases.append((
        "manifest-target-outside",
        build_archive(
            "target-outside",
            [good_file],
            manifest=_manifest([file_entry], {"other/path": {"state": "absent"}}),
        ),
        ["--dry-run"],
    ))
    for cname, arch_path, extra in restore_cases:
        runner.run_case(
            "safe-restore/" + cname,
            ["safe-restore", sr_backup, arch_path, sr_root] + extra,
        )

    # --- create-snapshot: managed whitelist + self-check (paths normalised) --
    cs_root = os.path.abspath(os.path.join(workdir, "cs-root"))
    cs_backup = os.path.abspath(os.path.join(workdir, "cs-backup"))
    for rel, body in (
        ("etc/config/openclash", b"config openclash 'config'\n"),
        ("etc/openclash/config/openclash.yaml", b"proxies: []\n"),
        ("etc/openclash/landing_nodes.yaml", b"proxies: []\n"),
        ("etc/openclash/secrets.yaml", b'controller_secret: "x"\n'),
    ):
        full = os.path.join(cs_root, *rel.split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(body)
        os.chmod(full, 0o600)
    os.makedirs(os.path.join(cs_root, "etc", "openclash", "rule_provider"), exist_ok=True)
    # Pre-create the backup dir with default permissions: Python's 0o700
    # makedirs/chmod interacts badly with some Windows ACL setups, and this
    # directory is shared by both engines.
    os.makedirs(cs_backup, exist_ok=True)
    runner.run_case(
        "create-snapshot/managed",
        [
            "create-snapshot",
            cs_backup,
            cs_root,
            os.path.join(cs_root, "etc", "openclash"),
            "0",
            os.path.join(cs_root, "etc", "openclash", "config", "openclash.yaml"),
            os.path.join(cs_root, "etc", "openclash", "landing_nodes.yaml"),
            os.path.join(cs_root, "etc", "openclash", "high_risk_custom.yaml"),
            os.path.join(cs_root, "etc", "openclash", "rule_provider", "high_risk_custom.yaml"),
            os.path.join(cs_root, "etc", "openclash", "secrets.yaml"),
            cs_root,
        ],
        normalize_streams=[
            (r"available=[0-9]+", "available=<N>"),
            (r"openclash-backup-[0-9]{8}-[0-9]{6}-[0-9]+-[0-9a-f]+\.tar\.gz", "<ARCH>"),
        ],
    )
    runner.run_case(
        "create-snapshot/target-outside-root",
        [
            "create-snapshot",
            cs_backup,
            cs_root,
            os.path.join(cs_root, "etc", "openclash"),
            "0",
            os.path.join(sr_work, "outside-target.yaml"),
            "",
            "",
            "",
            "",
            cs_root,
        ],
    )

    # --- validate-url / usage ----------------------------------------------
    for i, url in enumerate([
        "https://gist.githubusercontent.com/u/g/raw/x.yaml",
        "https://raw.githubusercontent.com/u/r/main/a.yaml",
        "http://api.github.com/x",
        "HTTPS://API.GITHUB.COM/x",
        "https://user:pw@api.github.com/x",
        "https://api.github.com:443/x",
        "https://api.github.com:8443/x",
        "https://api.github.com:+443/x",
        "https://api.github.com:70000/x",
        "https://api.github.com:/x",
        "https://api.github.com/",
        "https://[::1/x",
        "https://[zz]/x",
        "ftp://api.github.com/x",
        "//api.github.com/x",
    ]):
        runner.run_case(f"validate-url/{i}", ["validate-url", url])
    runner.run_case("usage/no-args", [])
    runner.run_case("usage/unknown", ["no-such-command"])
    runner.run_case("usage/wrong-arity", ["render", "only-two", "args"])

    print(f"\n{runner.checked - runner.failures}/{runner.checked} cases byte-identical")
    if mode == "freeze" and not runner.failures:
        with open(args.freeze, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({"schema": 1, "source": "frozen reference output of the former Python engine",
                       "count": len(runner.recorded), "cases": runner.recorded}, fh, ensure_ascii=False, indent=1, sort_keys=True)
            fh.write("\n")
        print(f"froze {len(runner.recorded)} cases -> {args.freeze}")
    if mode == "golden":
        missing = sorted(set(golden) - set(runner.recorded))
        if missing or len(golden) != 102:
            print(f"FAIL golden coverage: {len(golden)} frozen, missing runs {missing}")
            runner.failures += 1
        via_bin = sum(1 for k in runner.recorded if runner.go_binary and k.split("/")[0] in RETAINED_SUBCMDS)
        print(f"golden scope: {len(runner.recorded)}/{len(golden)} cases; {via_bin} via homenet __engine, {len(runner.recorded) - via_bin} via the policy test dispatcher")
    if args.keep:
        print(f"workdir kept: {workdir}")
    else:
        shutil.rmtree(workdir, ignore_errors=True)
    return 1 if runner.failures else 0


if __name__ == "__main__":
    sys.exit(main())
