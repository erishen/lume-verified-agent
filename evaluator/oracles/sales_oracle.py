#!/usr/bin/env python3
"""sales_oracle.py — 跨语言独立 Oracle（Python 实现）。

独立读取 CSV（不经过 JS 解析器 / Agent 程序），过滤负值异常（退货行），
重算 mean_units / median_units / valid_rows / total_units，输出 JSON 供
evaluator/plugins/python-oracle.mjs 与证据输出比对。
"""
import csv
import json
import statistics
import sys

if len(sys.argv) < 2:
    print(json.dumps({"error": "usage: sales_oracle.py <csv>"}))
    sys.exit(2)

rows = list(csv.DictReader(open(sys.argv[1], newline="", encoding="utf-8")))
units = [float(r["units"]) for r in rows if r.get("units") not in (None, "")]
valid = [u for u in units if u >= 0]

out = {
    "oracle": "python3",
    "data": sys.argv[1],
    "rows_total": len(units),
    "rows_valid": len(valid),
    "mean_units": round(sum(valid) / len(valid), 6) if valid else None,
    "median_units": statistics.median(valid) if valid else None,
    "total_units": sum(valid),
}
print(json.dumps(out))
