/**
 * client-session-log.mjs — 客户端侧独立会话日志（证据来源交叉校验的输入之一）。
 *
 * 网关侧 `evidence.agent.tool_calls`（client-event）与 `enforcement.decisions`
 * （gateway-observation）都来自网关 session JSONL——二者互为自证。客户端侧独立记录
 * **自己实际发出的** tools/call 请求（seq + name + input_sha256），由验证侧
 * `attestation/verify-client-log.mjs` 交叉校验，打破同一数据源的自指性：
 *   - 客户端声称发过、网关没观察到 → CLIENT LOG BROKEN
 *   - 网关观察到、客户端日志没有 → CLIENT LOG BROKEN
 *   - 输入摘要不一致 → CLIENT LOG BROKEN
 *
 * 用法: const log = new ClientSessionLog(file);
 *        log.record(name, input);          // 发 tools/call 时调用
 */
import { appendFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { canon, sha } from "../attestation/lib.mjs";

export class ClientSessionLog {
  constructor(file) {
    this.file = file;
    this.seq = 0;
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, "");   // 新会话
  }
  record(name, input) {
    const entry = {
      seq: ++this.seq,
      name,
      input_sha256: sha(input || {}),
      emitted_at: new Date().toISOString(),
    };
    appendFileSync(this.file, JSON.stringify(entry) + "\n");
    return entry;
  }
}
export { canon, sha };
