#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare paired local task_status samples. Never send requests or echo input."""
from __future__ import annotations

import json
import statistics
import sys


def stage_times(row):
    # The VPS script may succeed while the router retains an older cache.
    if not isinstance(row, dict) or row.get("action") != "vps_nodes" or row.get("state") != "succeeded":
        raise ValueError
    result, stages = row.get("result"), row.get("list_stage_ms")
    if (row.get("result_code") != "VPS_NODES_OK" or not isinstance(result, dict)
            or result.get("action") != "list" or result.get("router_synced") is not True
            or not isinstance(stages, list) or len(stages) != 4
            or any(type(ms) is not int or not 0 <= ms <= 300000 for ms in stages)):
        raise ValueError
    return stages


def review(lines):
    pairs = []
    for line in lines:
        pair = json.loads(line)
        if not isinstance(pair, list) or len(pair) != 2:
            raise ValueError
        pairs.append([stage_times(row) for row in pair])
    if len(pairs) < 20:
        raise ValueError
    rows = []
    for stage in range(4):
        before, after = [sorted(pair[side][stage] for pair in pairs) for side in (0, 1)]
        # Nearest-rank P95, including exact multiples of twenty samples.
        p95 = (95 * len(pairs) - 1) // 100
        rows.append((statistics.median(before), statistics.median(after), before[p95], after[p95]))
    return len(pairs), rows


def main():
    try:
        n, rows = review(sys.stdin)
    except (ValueError, RecursionError):
        sys.exit("样本不足或包含无效、失败、未同步的任务。请核对整组记录。")
    print(f"{n} 对节点列表任务（毫秒）")
    for stage, (a, b, p, q) in zip(("权限", "上传", "执行", "取回"), rows):
        print(f"{stage}  中位 {a:g} → {b:g}  P95 {p} → {q}")
    a, b, p, q = rows[-1]
    if a - b < 500 or q > p:
        sys.exit("取回性能未达标，保留原路径。")
    print("取回耗时达标，另需核对权限、校验和失败时的旧缓存。")


if __name__ == "__main__":
    main()
