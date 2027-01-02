# AGENTS.md — 通过网关开发 Lume 应用（给 OpenCode 等外部 Agent）

本仓库是 `lume-verified-agent`：AI 写 Lume 代码 → 机器验证门 → 受限执行 → 独立验收的参考实现。
当任务要求「写一个 Lume 分析/清洗/聚合程序并执行」时，按以下流程走，**只使用 MCP 网关工具**。

## 工具（MCP server：`lume-gateway-lume` / `lume-gateway-app`）

| 工具 | 用途 |
|---|---|
| `lume_reference` | **先调用**：Lume 语法速查 + 当前授权数据模块的列名/类型/行数/样例 |
| `generate_program` | 提交 `{ "lang": "lume", "source": "<完整源码>", "modules": { "lib/x.lume": "<源码>" } }`（`modules` 可选，用于多文件应用） |
| `machine_verify` | 调 lume-core 机器验证门（类型检查 + interp/text/llvm 三后端逐字节一致 + `//@semantic` 语义核对 + parser fuzz） |
| `execute` | 只执行已通过 gate 的程序；**参数只传 `{}`**，不要传 `verified_program` / `target` |
| `read_data` | 读授权数据源（JSON 数据 + 数据模块 schema） |

## 必须遵守

1. **先 `lume_reference`**：用返回的 `examples` 参考验证过的写法，用 `data_modules[].exports` 里的真实列名与类型，不要猜。
2. 源码遵循速查里的语法要点：`while (cond) {}` 带括号；浮点字面量带小数点；空数组带元素类型
   （`let a: string[] = [];`）；数组追加用 `names = push(names, s)`；`any` 不是类型；
   不要用 `server {}` / `run()` / `http_get()`。
3. 至少写一条 `//@semantic <label>: <expr>`：label 小写+下划线；表达式里的标识符必须是程序里
   `let`/参数/函数定义过的；并且至少一个 `print(...)` 要提到该 label 或标识符。
4. 指标输出固定格式 `name = <数值>`（等号两边各一个空格）；分组行
   `--- by category ---` 后每类一行 `<Category>: <N> items, <M> units`。
5. `machine_verify` 返回 `reject` 时读 `reason`、`diagnostics`（行号级编译器错误）和 `hints`（修复建议）修改源码后
   **重新 `generate_program` 再 `machine_verify`**，直到 `pass`；`pass` 后才 `execute`。
6. 多文件应用把库文件放 `modules`（如 `lib/clean.lume`），入口用 `import "lib/clean.lume" as clean;`；
   模块内导入数据模块的相对路径多一层 `../`（入口在 `build/<name>.lume`）。
7. 数据模块在入口里的导入路径是 `../data/generated/<name>.lume`（以 `lume_reference` 的 `path` 为准）。
8. 最终 stdout 就是交付物，会被独立 Evaluator 按任务验收标准逐行核对；不要打印调试日志。

## 示例骨架

```lume
//@semantic rows_ok: rows >= 1
import "../data/generated/inventory.lume" as data;
let q: int[] = data.QUANTITY;
let rows: int = 0;
let i: int = 0;
while (i < len(q)) { if (q[i] > 0) { rows = rows + 1; } i = i + 1; }
print("rows = " + str(rows));
```
