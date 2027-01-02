# Lume 程序速查（给通过网关写代码的 Agent）

> 网关工具 `lume_reference` 返回本文件 + 经三后端验证的应用示例（`examples`）+ 当前数据模块 schema。写代码前先读。
> 本速查只覆盖**经网关验证与执行**的纯计算程序（三后端 interp/text/llvm 一致）。

## 1. 程序骨架

```lume
//@semantic rows_ok: count >= 1

import "../data/generated/sales.lume" as data;

let n: int = len(data.UNITS);
let total: int = 0;
let i: int = 0;
while (i < n) {
  total = total + data.UNITS[i];
  i = i + 1;
}
let count: int = n;
print("rows = " + str(count));
print("total_units = " + str(total));
```

## 2. 语法要点（全部是机器验证门会拒的坑）

| 规则 | 正确写法 | 错误写法（门会拒） |
|---|---|---|
| `while` 条件必须有括号 | `while (i < n) { ... }` | `while i < n { ... }` |
| 变量类型标注 | `let count: int = 0;` · `let names: string[] = [];` · `let p: float = 1.5;` | `let p: float = 1;`（int 字面量） |
| 浮点字面量带小数点 | `0.0` · `1.5` · `299.99` | 用 int 给 float 赋值 |
| 数组追加：重新赋值 | `names = push(names, s);` | `push(names, s);` 丢弃返回值 / 原地修改 |
| 数组元素不能下标赋值 | 用 `push` 重新构建，或写 `set_int(xs, i, v)` 返回新数组再赋回 | `xs[i] = v;`（`invalid assignment target`） |
| 空数组必须带元素类型 | `let a: string[] = [];` | `let a = [];` |
| 函数 | `func mean(xs: float[]): float { return ...; }` | `func f(x: any)`（`any` 不是类型） |
| 字符串拼接 | `"a" + str(x)` | 直接把数字拼进字符串 |
| `for` 循环 | `for (let k in m) { ... }` 或 `while` | — |
| 模块导入 | `import "lib/stats.lume" as stats;` | 绝对路径 / 越出 `build/` |
| 导出 | `export let RATE = 0.1;` · `export func f(): float { ... }` | 顶层未 export 的绑定外部不可见 |
| 禁止形态 | 纯计算 | `server { ... }` · `run()` · `http_get()`（语义层直接拒） |

## 3. 输出契约（验收读 stdout）

- 指标行固定格式：`<name> = <数值>`（等号两边各一个空格，一行一个）。
- 分组行：`--- by category ---` 后每类一行 `<Category>: <N> items, <M> units`。
- 语义声明 `//@semantic <label>: <expr>`：
  - label 用 `[a-z_][a-z0-9_]*`（不要连字符）；
  - 表达式里引用的每个标识符都必须是程序里定义过的（`let` / 函数参数 / 函数名）；
  - 至少一个 `print(...)` 要提到 label 或表达式里的某个标识符（否则判「未兑现」）。
- 只打印报告内容，不要打印调试日志（验收按行精确匹配）。

## 4. 数据模块

- 数据是**平行数组**（`string[]` / `float[]` / `int[]`），同一下标是一行。
- 用 `import "<相对入口文件的路径>" as data;` 引入；入口在 `build/<name>.lume`，
  因此数据模块写成 `../data/generated/<name>.lume`。
- 模块内 `import "../../data/generated/<name>.lume"`（模块在 `build/<sub>/` 下）。
- 可用导出名与类型由 `lume_reference` 的 `data_modules` 字段给出，不要猜列名。

## 5. 工作流

1. `lume_reference` 读速查 + 示例 + 数据 schema；
2. 写完整 Lume 源码（可附 `modules` 拆分多文件），`generate_program` 提交
   `{ "program": { "lang": "lume", "source": "...", "modules": { "lib/stats.lume": "..." } } }`
   （`program` 包装层不能省：顶层直接给 `lang`/`source` 会被网关显式拒绝）；
3. `machine_verify`：`reject` 时读 `reason`、`diagnostics`（行号级错误）与 `hints`（修复建议）修改源码后重新提交，直到 `pass`；
4. `execute` 只传 `{}`（不要传 `verified_program` / `target`，客户端不能声明已验证程序）；
5. 输出交给独立 Evaluator 验收（任务专属验收标准，不信任程序自述）。
