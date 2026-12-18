# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest


class ListTimingTest(unittest.TestCase):
    def sample(self, ms):
        return {"action": "vps_nodes", "state": "succeeded", "result_code": "VPS_NODES_OK",
                "list_stage_ms": [120, 500, 720, ms],
                "result": {"action": "list", "router_synced": True}, "log_tail": ["private-canary"]}

    def check(self, pairs, ok):
        data = "\n".join(json.dumps(pair) for pair in pairs)
        script = Path(__file__).resolve().parents[1] / "scripts/review-list-timing.py"
        result = subprocess.run([sys.executable, "-X", "utf8", str(script)], input=data.encode(),
                                capture_output=True, timeout=10)
        log = (result.stdout + result.stderr).decode()
        self.assertNotIn("private-canary", log)
        self.assertNotIn("Traceback", log)
        self.assertEqual(result.returncode == 0, ok)
        return log

    def test_threshold_and_tail(self):
        pairs = [[self.sample(900), self.sample(400)] for _ in range(20)]
        pairs[-1][1] = self.sample(1500)
        self.assertIn("P95 900 → 400", self.check(pairs, True))
        pairs[-2][1] = self.sample(901)
        self.check(pairs, False)
        self.check([[self.sample(900), self.sample(401)]] * 20, False)

    def test_incomplete_or_unsynced_pair_never_passes(self):
        good = [self.sample(1500), self.sample(100)]
        self.check([good] * 19, False)
        for bad in (dict(self.sample(100), state="failed"), dict(self.sample(100), list_stage_ms=[10]),
                    dict(self.sample(100), result={"action": "list", "router_synced": False}),
                    dict(self.sample(100), list_stage_ms=[10, 10, 10, True])):
            self.check([good] * 20 + [[good[0], bad]], False)
