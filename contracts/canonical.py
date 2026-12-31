#!/usr/bin/env python3
"""canonical.py — 契约 canonical 共享模块（语言无关，四栈一致）。

契约 canonical 规范（P0-1，2026-12-31 定稿）：
  1. 键排序：sort_keys（对象键按 UTF-8 码点升序，与 JS Object.keys().sort()、Rust BTreeMap 一致）。
  2. 紧凑分隔符："," 与 ":"（无空格）。
  3. 字符串：字面 UTF-8（**ensure_ascii=False**）——非 ASCII（中文/emoji）不转义，
     与 JS JSON.stringify / Rust serde_json 字面输出一致（修复 P0-1 非 ASCII 分歧）。
  4. 数字：**ECMAScript 格式**（RFC 8785 JCS 规则）——整数 float 去 ".0"、-0 归一为 0、
     指数去前导零且正指数带 "+"，与 JS JSON.stringify 数字一致。
     契约数据建议整数（|n| < 2^53）或常规浮点；NaN / Infinity 禁止。
  5. default=str：非 JSON 原生类型（如自定义对象）按 str 兜底（保持既有行为）。

与 contracts/verify-contract.py、scripts/run-verified.sh、attestation/lib.mjs、
contracts/fuzz-contract.mjs、adapters/{js,ts,rust} 的 canon 对齐；JS/Rust 端原生
满足第 3、4 条（JSON.stringify / serde_json 字面 UTF-8），本模块供 Python 端复刻。

用法:
    from canonical import canon, sha
"""
import json
import math

__all__ = ["ecma_num", "canon", "sha"]


def ecma_num(n):
    """ECMAScript 数字序列化（复刻 JS JSON.stringify 对 number 的输出）。

    - bool 先判定（JSON 里 true/false，非数字）。
    - int：十进制（契约建议 |n| < 2^53，避免 JS double 精度丢失）。
    - float：-0.0 -> "0"；整数 float（1e-6 <= |n| < 1e21）-> 十进制无 ".0"；
      否则最短往返（Python repr）转 JS 格式（指数去前导零、正指数带 "+"）。
    - NaN / Infinity：禁止（契约 canonical 不允许）。
    """
    if isinstance(n, bool):
        return "true" if n else "false"
    if isinstance(n, int):
        return str(n)
    if isinstance(n, float):
        if math.isnan(n) or math.isinf(n):
            raise ValueError("NaN/Infinity not allowed in canonical JSON")
        if n == 0.0:
            return "0"  # -0.0 -> 0（JS JSON.stringify(-0) === "0"）
        r = repr(n)  # 最短往返（Python repr 与 JS String 数值一致，仅格式不同）
        if "e" in r or "E" in r:
            mant, _, exp = r.partition("e" if "e" in r else "E")
            e = int(exp)
            if 1e-6 <= abs(n) < 1e21:
                # JS 十进制：把科学计数法展开
                return _expand_dec(mant, e)
            # JS 指数：去前导零、正指数带 "+"
            return mant + "e" + ("+" + str(e) if e > 0 else str(e))
        if r.endswith(".0") and 1e-6 <= abs(n) < 1e21:
            return r[:-2]  # 1.0 -> "1"（JS JSON.stringify(1.0) === "1"）
        return r
    raise TypeError("unsupported type in canonical JSON: %s" % type(n).__name__)


def _expand_dec(mant, exp):
    """把科学计数法尾数 mant + 指数 exp 展开为 JS 十进制（|n| 在 [1e-6, 1e21)）。"""
    digits = mant.replace(".", "")
    neg = digits.startswith("-")
    if neg:
        digits = digits[1:]
    point = mant.find(".")  # 小数点在尾数中的位置（无小数点则 -1）
    int_len = point if point >= 0 else len(digits)  # 小数点前的位数
    # 实际值 = digits × 10^(exp - (len(digits) - int_len))
    shift = exp - (len(digits) - int_len)
    if shift >= 0:
        out = digits + "0" * shift
    else:
        out = "0." + "0" * (-shift - 1) + digits
    return ("-" + out) if neg else out


def canon(o):
    """契约 canonical：sort_keys + 紧凑分隔符 + ensure_ascii=False + ECMAScript 数字。"""
    return _canon_inner(o)


def _canon_inner(o):
    if o is None:
        return "null"
    if isinstance(o, bool):
        return "true" if o else "false"
    if isinstance(o, (int, float)):
        return ecma_num(o)
    if isinstance(o, str):
        # 字面 UTF-8：JSON 字符串转义（引号/反斜杠/控制字符），非 ASCII 不转义
        return json.dumps(o, ensure_ascii=False)
    if isinstance(o, (list, tuple)):
        return "[" + ",".join(_canon_inner(x) for x in o) + "]"
    if isinstance(o, dict):
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=False) + ":" + _canon_inner(v)
            for k, v in sorted(o.items(), key=lambda kv: kv[0])
        ) + "}"
    # default=str 兜底（非 JSON 原生类型）
    return json.dumps(str(o), ensure_ascii=False)


def sha(o):
    """契约 canonical sha256（对象或字符串）。"""
    import hashlib
    s = o if isinstance(o, str) else canon(o)
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


if __name__ == "__main__":
    # 自测：与 JS JSON.stringify 数字格式对照（node 交叉验证见 golden-canonical.mjs）
    cases = [1.0, 1e20, 1e21, -0.0, 1.5, 0.1, 1, -3, 1e-6, 1e-7, 1.5e-7,
             123456789012345678, 1e15, 1.2345678901234567e18, 0.000001, -1.5]
    for c in cases:
        print(repr(c), "->", ecma_num(c))
