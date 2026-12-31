# 契约 Canonical 规范（CANONICAL.md）

> P0-1（2026-12-31）定稿。四栈（Python / JS / TS / Rust）**必须产出逐字节一致**的
> canonical 序列化，否则同一份数据算出的事件哈希不同、跨语言互认不成立。
> 本文件是权威定义；实现见 `contracts/canonical.py`（Python）、`attestation/lib.mjs` /
> `contracts/fuzz-contract.mjs` / `adapters/{js,ts}`（JS 原生）、`adapters/rust/src/main.rs`
> （Rust）。校验：`make contract`（四栈契约一致）+ `make fuzz-contract`（ASCII 属性测试）
> + `make golden`（非 ASCII / 数字格式 golden，CI Gate）。

## 1. 规则

对任意 JSON 值 `o`，canonical 序列化 `canon(o)` 定义如下：

| 类型 | 规则 | 跨栈依据 |
|---|---|---|
| `null` | `null` | 全部一致 |
| `bool` | `true` / `false` | 全部一致 |
| 整数 | 十进制（建议 \|n\| < 2^53，避免 JS double 丢精度） | Python `str` / JS `String` / Rust `to_string` |
| 浮点 | **ECMAScript 格式**（见 §2） | JS `JSON.stringify` / Python `canonical.ecma_num` / Rust `ecma_num` 复刻 |
| 字符串 | **字面 UTF-8**（非 ASCII 不转义），JSON 引号/反斜杠/控制字符转义 | Python `ensure_ascii=False` / JS `JSON.stringify` / Rust `serde_json` |
| 数组 | `[` + 元素 canon 逗号连接 + `]` | 全部一致 |
| 对象 | 键按 **UTF-8 码点升序**（`sort_keys`），`{` + `键`:`值` 逗号连接 + `}` | Python `sort_keys` / JS `Object.keys().sort()` / Rust `BTreeMap` |
| 分隔符 | 紧凑：`,` 与 `:`（无空格） | 全部一致 |
| NaN / Infinity | **禁止**（契约 canonical 不允许） | 四栈一致拒绝 |
| 非 JSON 原生类型 | `str(o)` 兜底（保持既有 `default=str` 行为） | Python `default=str` |

## 2. ECMAScript 数字格式（浮点）

复刻 JS `JSON.stringify(number)`（RFC 8785 JCS 数字规则），四栈必须一致：

| 值 | 输出 | 说明 |
|---|---|---|
| `-0.0` | `0` | JS `JSON.stringify(-0) === "0"` |
| `1.0` | `1` | 整数 float 去 `.0` |
| `1e20` | `100000000000000000000` | \|n\| < 1e21 → 十进制展开 |
| `1e21` | `1e+21` | \|n\| >= 1e21 → 指数，正指数带 `+` |
| `1e-6` | `0.000001` | \|n\| >= 1e-6 → 十进制 |
| `1e-7` | `1e-7` | \|n\| < 1e-6 → 指数 |
| `1.5e-7` | `1.5e-7` | 指数去前导零 |

**为什么**：Python `json.dumps(1.0)` = `"1.0"`、`json.dumps(1e20)` = `"1e+20"`、
`json.dumps(-0.0)` = `"-0.0"`，与 JS 不一致 → 同一浮点字段在四栈算出不同哈希。
统一采用 ECMAScript 格式后，Python / Rust 各自复刻（`canonical.ecma_num` / Rust `ecma_num`），
JS 原生满足。

## 3. 为什么 `ensure_ascii=False`（字符串）

Python `json.dumps` 默认 `ensure_ascii=True` → 非 ASCII（中文 / emoji）转 `\uXXXX`；
JS `JSON.stringify` / Rust `serde_json` 输出**字面 UTF-8**。同一含中文的 `data` / `output` /
`source` 在 Python 校验器与 JS / Rust 适配器算出不同哈希（收敛到 **EV-5**）。
P0-1 统一为**字面 UTF-8**（Python 端 `ensure_ascii=False`）。

## 4. 契约数据建议（数字）

- 整数：`|n| < 2^53`（JS `Number` 精确整数上限；超过则 JS 丢精度，四栈分歧——见 golden 用例）。
- 浮点：常规业务数值（有限、非极端指数）；极端浮点（> 1e21、< 1e-6）按 §2 指数规则。
- **不要**把 `NaN` / `Infinity` / 超 2^53 整数写入契约哈希输入。

## 5. 校验（CI Gate）

```bash
make contract   # 四栈产出同一契约 + 契约校验器独立重算全绿
make fuzz-contract   # ASCII 属性测试（任意 ASCII 程序输入）
make golden     # 非 ASCII + 数字格式 golden（中文/emoji/浮点/负零/嵌套）
```

三者任一失败 = 契约 canonical 分叉，禁止发布。

## 6. 变更纪律

canonical 是**契约面**（与 `contracts/evidence.schema.json` 同级）。改动须显式升版
（`contracts/BASELINE.json` / `docs/CONTRACT-FREEZE.md`），不得静默漂移——见 `make contract-freeze`。
