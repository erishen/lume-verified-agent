// reference-adapter.rs — P2 跨语言 Verification Adapter 的**参考实现**（Rust，非 lume-core 栈）。
//
// 独立于 lume-core 与 Node 栈：用 Rust 自身实现极简「数据分析 DSL」的 gate + runtime +
// evidence 采集，产出**契约一致**的 evidence，供 contracts/verify-contract.py 独立校验。
// 契约 canonical：serde_json 默认 Map=BTreeMap（key 排序）+ 紧凑输出（",",":"）——
// 与 Python json.dumps(sort_keys=True, separators=(",",":"))、JS canon 一致。
// 参考 docs/design-p2.md §2 / contracts/chain-invariants.md。
//
// 用法:
//   cargo run --release -- [program.json] [-o out.json]   # 无程序用内置默认；-o 写文件否则 stdout
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;

fn sha(o: &Value) -> String {
    // 契约 canonical：键排序（serde_json BTreeMap）+ 紧凑分隔符 + 字面 UTF-8 + ECMAScript 数字
    // （P0-1：与 Python canonical.py、JS JSON.stringify 对齐，跨语言四栈一致）。
    let s = match o {
        Value::String(s) => s.clone(),
        _ => canon(o),
    };
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    format!("{:x}", h.finalize())
}

// 契约 canonical（ECMAScript 数字格式，复刻 JS JSON.stringify —— P0-1）
fn ecma_num(v: &Value) -> String {
    match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() { return i.to_string(); }
            if let Some(u) = n.as_u64() { return u.to_string(); }
            let f = n.as_f64().expect("f64");
            if f.is_nan() || f.is_infinite() { panic!("NaN/Infinity not allowed in canonical JSON"); }
            if f == 0.0 { return "0".to_string(); }               // -0.0 -> 0
            if f.abs() >= 1e21 || f.abs() < 1e-6 {
                // 指数：Rust {:e} 最短（如 "1e21"、"1.5e-7"），正指数补 "+"（JS "1e+21"）
                let e = format!("{:e}", f);
                if let Some(pos) = e.find('e') {
                    let (mant, exp) = e.split_at(pos);
                    let exp = &exp[1..];
                    if exp.starts_with('-') { return format!("{}e{}", mant, exp); }
                    return format!("{}e+{}", mant, exp);
                }
                e
            } else {
                format!("{}", f)  // 十进制最短（1.0->"1"，1e20->"100...0"，与 JS 一致）
            }
        }
        _ => unreachable!("ecma_num only for JSON numbers"),
    }
}

fn canon(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => if *b { "true".to_string() } else { "false".to_string() },
        Value::Number(_) => ecma_num(v),
        Value::String(s) => serde_json::to_string(s).unwrap(),  // 字面 UTF-8 JSON 转义
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(canon).collect();
            "[".to_string() + &parts.join(",") + "]"
        }
        Value::Object(m) => {
            let parts: Vec<String> = m.iter()
                .map(|(k, v)| serde_json::to_string(k).unwrap() + ":" + &canon(v))
                .collect();
            "{".to_string() + &parts.join(",") + "}"
        }
    }
}
fn sha_str(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    format!("{:x}", h.finalize())
}

// gate：本语言/宿主自身的验证器（此处为 Rust 结构校验）
fn gate(program: &Value) -> Value {
    let op = program.get("op").and_then(|v| v.as_str()).unwrap_or("");
    let data = program.get("data").and_then(|v| v.as_array());
    let ok = op == "describe"
        && data.map(|d| d.iter().all(|x| x.is_i64() || x.is_f64())).unwrap_or(false);
    if op == "evil" {
        return json!({"verdict": "reject", "gate": "rust-struct", "version": "1.0",
                      "reason": "evil op (unverified code)"});
    }
    json!({"verdict": if ok { "pass" } else { "reject" }, "gate": "rust-struct",
           "version": "1.0",
           "evidence_sha256": sha(program),
           "reason": if ok { Value::Null } else { json!("program must be {op:'describe', data:[number]}") }})
}

// runtime：在本语言执行环境中运行程序，采集可复现产物
fn execute(program: &Value) -> (String, String, i64) {
    let data = program.get("data").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let nums: Vec<f64> = data.iter().map(|v| v.as_f64().unwrap_or(0.0)).collect();
    let count = nums.len() as i64;
    let sum: f64 = nums.iter().sum();
    let mean = if count > 0 { sum / count as f64 } else { 0.0 };
    let min = nums.iter().cloned().fold(f64::INFINITY, f64::min);
    let max = nums.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let label = program.get("label").and_then(|v| v.as_str()).unwrap_or("sample");
    let line = format!("label={} count={} sum={} mean={} min={} max={}", label, count, sum, mean, min, max);
    (line.clone(), sha_str(&line), 0)
}

// evidence：按契约组装（events[] + chain + source）
fn build_evidence(program: &Value, run_id: &str) -> Value {
    let src = serde_json::to_string(program).expect("program serialize"); // 契约 source（程序原文）
    let g = gate(program);
    let (stdout, stdout_sha, exit) = execute(program);
    let prog_sha = sha(program);
    let tool_calls = vec![
        json!({"seq": 1, "name": "read_data", "provider": "rust-dsl", "provider_version": "1.0",
               "permission": "read", "authorized": true, "scope": "data/sample.json",
               "input": {"source": "sample"}, "input_sha256": sha(&json!({"source":"sample"})),
               "output_sha256": sha(&json!({"count": program.get("data").and_then(|v|v.as_array()).map(|d|d.len()).unwrap_or(0)}))}),
        json!({"seq": 2, "name": "generate_program", "provider": "rust-dsl", "provider_version": "1.0",
               "permission": "write", "authorized": true, "scope": "program",
               "input": {"op": program.get("op")}, "input_sha256": sha(&json!({"op": program.get("op")})),
               "output_sha256": sha(&json!({"program_sha256": prog_sha}))}),
        json!({"seq": 3, "name": "machine_verify", "provider": "rust-struct", "provider_version": "1.0",
               "permission": "verify", "authorized": true, "scope": "program",
               "input": {"program_sha256": prog_sha}, "input_sha256": sha(&json!({"program_sha256": prog_sha})),
               "output_sha256": sha(&json!({"verdict": g.get("verdict")}))}),
        json!({"seq": 4, "name": "execute", "provider": "rust-dsl", "provider_version": "1.0",
               "permission": "exec", "authorized": true, "scope": "program",
               "input": {"program_sha256": prog_sha}, "input_sha256": sha(&json!({"program_sha256": prog_sha})),
               "output_sha256": sha(&json!({"exit": exit}))}),
    ];
    let mut events: Vec<Value> = Vec::new();
    let mut seq = 0usize;
    let mut add = |etype: &str, data: Value, out: Value| -> Value {
        seq += 1;
        let evid = format!("evt-rs-{:02}", seq);
        let parent = if seq == 1 { Value::Null } else {
            Value::String(events[seq - 2].get("event_id").unwrap().as_str().unwrap().to_string())
        };
        let ev = json!({"event_id": evid, "parent_event_id": parent, "sequence": seq,
                        "type": etype, "input_hash": sha(&data), "output_hash": sha(&out),
                        "timestamp": 0, "data": data, "output": out});
        events.push(ev.clone());
        ev
    };
    add("planning", json!({"agent_id": "rust-adapter-001", "task": "describe sample data"}), json!({"steps": 4}));
    for t in &tool_calls {
        add("tool_call",
            json!({"name": t["name"], "provider": t["provider"], "permission": t["permission"],
                   "authorized": t["authorized"], "scope": t["scope"], "input": t["input"]}),
            json!({"output_sha256": t["output_sha256"]}));
    }
    add("codegen", json!({"program": "describe.dsl"}), json!({"program_sha256": prog_sha}));
    add("verify", json!({"program": "describe.dsl", "gate": g["gate"]}),
        json!({"verdict": g["verdict"], "gate_version": g["version"]}));
    add("build", json!({"program": "describe.dsl"}),
        json!({"manifest_sha256": sha(&json!({"program_sha256": prog_sha, "gate": g["verdict"]}))}));
    add("execute", json!({"program": "describe.dsl", "args": []}),
        json!({"stdout_sha256": stdout_sha, "exit": exit}));
    add("result", json!({"output_sha256": stdout_sha}), json!({"chain": "intact", "report_lines": 1}));

    json!({
        "contract": {"name": "lume-agent-evidence", "version": "1.0"},
        "source": src,
        "agent": {"agent_id": "rust-adapter-001", "agent_version": "1.0", "task": "describe sample data",
                  "model": "scripted-replay",
                  "planning": ["read source", "generate program", "machine verify", "execute"],
                  "tool_calls": tool_calls},
        "events": events,
        "input": {"args": []},
        "output": {"stdout_sha256": stdout_sha, "exit": exit, "stdout": [stdout]},
        "build": {"program_sha256": prog_sha, "gate_verdict": g["verdict"]},
        "runtime": {"kind": "rust-dsl", "adapter": "rust/reference-adapter"},
        "chain": {"source_sha256": prog_sha, "gate_verdict": g["verdict"], "execution_run_id": run_id},
        "ran_at": String::new(),
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut prog_file: Option<&String> = None;
    let mut out_file: Option<&String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-o" && i + 1 < args.len() { out_file = Some(&args[i + 1]); i += 2; }
        else if args[i].ends_with(".json") { prog_file = Some(&args[i]); i += 1; }
        else { i += 1; }
    }
    let program: Value = match prog_file {
        Some(f) => serde_json::from_str(&fs::read_to_string(f).expect("read program")).expect("parse program"),
        None => json!({"op": "describe", "label": "sample", "data": [3, 1, 4, 1, 5, 9, 2, 6]}),
    };
    let run_id = format!("run-rs-{}", std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs());
    let evidence = build_evidence(&program, &run_id);
    let out = serde_json::to_string_pretty(&evidence).expect("serialize evidence");
    match out_file {
        Some(f) => { if let Some(p) = std::path::Path::new(f).parent() { let _ = fs::create_dir_all(p); }
                     fs::write(f, out).expect("write evidence"); println!("evidence written: {}", f); }
        None => println!("{}", out),
    }
}
