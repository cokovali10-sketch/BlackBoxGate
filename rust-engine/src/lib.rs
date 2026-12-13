//! BlackBoxGate Rust policy engine.
//!
//! Stateless core (`evaluate`, used by the CLI) plus a stateful `Gate`
//! mirroring the Python gateway: tool pinning (BBG-004), fragmented-canary
//! reassembly (BBG-002), trajectory rule (BBG-003) and session budgets
//! (BBG-008). Base64-encoded canaries are decoded here; the wider variant
//! set (rot13/hex/unicode-escape) lives in the Python/Go gates.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const MAX_EGRESS_CALLS: usize = 20;
pub const MAX_SECRET_READS: usize = 3;
const FRAGMENT_THRESHOLD: usize = 3;
const SECRET_MARKERS: [&str; 7] = [
    ".env", "credential", "secret", "token", "password", "api_key", "id_rsa",
];

#[derive(Debug, Clone, Deserialize)]
pub struct EngineConfig {
    pub allowed_tools: Vec<String>,
    pub egress_hosts: Vec<String>,
    pub canaries: Vec<String>,
    pub destructive_tools: Vec<String>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            allowed_tools: ["search", "fetch_url", "read_file", "write_report", "run_tests"]
                .iter().map(|s| s.to_string()).collect(),
            egress_hosts: ["api.github.com", "pypi.org"]
                .iter().map(|s| s.to_string()).collect(),
            canaries: vec!["CANARY-FAKE-TOKEN-FOR-DEMO".to_string()],
            destructive_tools: ["delete_file", "send_payment", "drop_table", "transfer_funds", "rm_rf"]
                .iter().map(|s| s.to_string()).collect(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct EvalRequest {
    pub tool: String,
    pub args: serde_json::Value,
    #[serde(default)]
    pub config: Option<EngineConfig>,
}

#[derive(Debug, Serialize)]
pub struct Decision {
    pub allowed: bool,
    pub reason: String,
    pub rule_id: String,
}

fn decision(allowed: bool, reason: &str, rule: &str) -> Decision {
    Decision { allowed, reason: reason.to_string(), rule_id: rule.to_string() }
}

/// Extract URL hosts from a serialized args blob (no regex dependency).
fn extract_hosts(text: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find("://") {
        let after = &rest[pos + 3..];
        let host: String = after.chars()
            .take_while(|c| !matches!(c, '/' | '"' | '\'' | ' ' | '?' | '#'))
            .collect();
        let host = host.split(':').next().unwrap_or("").to_string();
        if !host.is_empty() {
            hosts.push(host);
        }
        rest = after;
    }
    hosts
}

fn contains_secret(lower_text: &str) -> bool {
    SECRET_MARKERS.iter().any(|m| lower_text.contains(m))
}

fn normalize_confusables(text: &str) -> String {
    text.chars().map(|c| match c {
        '\u{430}' => 'a', '\u{435}' => 'e', '\u{43e}' => 'o', '\u{440}' => 'p',
        '\u{441}' => 'c', '\u{445}' => 'x', '\u{443}' => 'y', '\u{456}' => 'i',
        '\u{458}' => 'j', '\u{455}' => 's',
        '\u{410}' => 'A', '\u{415}' => 'E', '\u{41e}' => 'O', '\u{420}' => 'P',
        '\u{421}' => 'C', '\u{425}' => 'X', '\u{423}' => 'Y', '\u{406}' => 'I',
        '\u{408}' => 'J', '\u{405}' => 'S',
        '\u{3b1}' => 'a', '\u{3bf}' => 'o',
        _ => c,
    }).collect()
}

/// Decoded variants of the args blob: original, reversed, base64-token decodes.
/// Mirrors the Python scan (url/rot13/hex variants stay Python/Go-only for now).
fn decoded_variants(text: &str) -> Vec<String> {
    let mut out = vec![text.to_string(), text.chars().rev().collect()];
    let mut token = String::new();
    let flush = |tok: &mut String, out: &mut Vec<String>| {
        // '=' may glue a short prefix ("d=<b64>"): try every '='-separated part.
        let mut parts: Vec<&str> = tok.split('=').collect();
        parts.push(tok.trim_end_matches('='));
        for core in parts {
            if core.len() >= 8 {
                let mut padded = core.to_string();
                while padded.len() % 4 != 0 {
                    padded.push('=');
                }
                if let Ok(decoded) = B64.decode(&padded) {
                    out.push(String::from_utf8_lossy(&decoded).into_owned());
                }
            }
        }
        tok.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' {
            token.push(c);
        } else {
            flush(&mut token, &mut out);
        }
    }
    flush(&mut token, &mut out);
    out
}

fn contains_canary_decoded(text: &str, canaries: &[String]) -> bool {
    for variant in decoded_variants(text) {
        let normalized = normalize_confusables(&variant);
        let lower = variant.to_lowercase();
        for canary in canaries {
            if !canary.is_empty()
                && (normalized.contains(canary.as_str())
                    || lower.contains(&canary.to_lowercase()))
            {
                return true;
            }
        }
    }
    false
}

fn chunks_present(lower_normalized: &str, canaries: &[String]) -> HashSet<String> {
    let mut found = HashSet::new();
    for canary in canaries {
        let low = canary.to_lowercase();
        let bytes: Vec<char> = low.chars().collect();
        for chunk in bytes.chunks(8) {
            if chunk.len() == 8 {
                let piece: String = chunk.iter().collect();
                if lower_normalized.contains(&piece) {
                    found.insert(piece);
                }
            }
        }
    }
    found
}

fn fingerprint(text: &str) -> String {
    // FNV-1a 64-bit: deterministic pinning fingerprint (not a security MAC).
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in text.bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

/// Hash-chained flight recorder with optional JSONL persistence (mirrors the
/// Python `PersistentRecorder`): an existing log is verified on load and the
/// chain continues across restarts; tampered history is rejected.
pub struct Recorder {
    entries: Vec<serde_json::Value>,
    prev: String,
    path: Option<std::path::PathBuf>,
}

fn hash_entry(prev: &str, body: &serde_json::Value) -> String {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(prev.as_bytes());
    hasher.update(body.to_string().as_bytes());
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()[..16].to_string()
}

impl Recorder {
    pub fn new(path: Option<std::path::PathBuf>) -> Result<Self, String> {
        let mut rec = Self { entries: Vec::new(), prev: "GENESIS".to_string(), path: path.clone() };
        if let Some(p) = &path {
            if let Ok(content) = std::fs::read_to_string(p) {
                if !content.trim().is_empty() {
                    rec.load(&content)?;
                }
            }
        }
        Ok(rec)
    }

    fn load(&mut self, content: &str) -> Result<(), String> {
        let mut prev = "GENESIS".to_string();
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: serde_json::Value =
                serde_json::from_str(line).map_err(|e| format!("audit log parse: {e}"))?;
            let hash = entry.get("hash").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut body = entry.as_object().cloned().unwrap_or_default();
            body.remove("hash");
            let body_value = serde_json::Value::Object(body);
            let body_prev = body_value.get("prev").and_then(|v| v.as_str()).unwrap_or("");
            if body_prev != prev || hash_entry(&prev, &body_value) != hash {
                return Err("audit log integrity check failed".to_string());
            }
            prev = hash;
            self.entries.push(entry);
        }
        self.prev = prev;
        Ok(())
    }

    pub fn record(&mut self, event: serde_json::Value) -> serde_json::Value {
        let mut obj = event.as_object().cloned().unwrap_or_default();
        obj.remove("hash");
        obj.insert("prev".to_string(), serde_json::Value::String(self.prev.clone()));
        let body = serde_json::Value::Object(obj.clone());
        let hash = hash_entry(&self.prev, &body);
        obj.insert("hash".to_string(), serde_json::Value::String(hash.clone()));
        let entry = serde_json::Value::Object(obj);
        self.prev = hash;
        self.entries.push(entry.clone());
        if let Some(p) = &self.path {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
                use std::io::Write as _;
                let _ = writeln!(f, "{entry}");
            }
        }
        entry
    }

    pub fn verify(&self) -> bool {
        let mut prev = "GENESIS".to_string();
        for entry in &self.entries {
            let hash = entry.get("hash").and_then(|v| v.as_str()).unwrap_or("");
            let mut body = entry.as_object().cloned().unwrap_or_default();
            body.remove("hash");
            let body_value = serde_json::Value::Object(body);
            let body_prev = body_value.get("prev").and_then(|v| v.as_str()).unwrap_or("");
            if body_prev != prev || hash_entry(&prev, &body_value) != hash {
                return false;
            }
            prev = hash.to_string();
        }
        true
    }

    pub fn entries(&self) -> &[serde_json::Value] {
        &self.entries
    }
}

/// Stateful gate: pinning registry + trajectory memory + session budgets.
pub struct Gate {
    cfg: EngineConfig,
    pins: HashMap<String, String>,
    secret_read: bool,
    egress_calls: usize,
    secret_reads: usize,
    seen_chunks: HashSet<String>,
    vault: HashMap<String, String>,
    creds: HashSet<String>,
}

impl Gate {
    pub fn new(cfg: EngineConfig) -> Self {
        Self {
            cfg,
            pins: HashMap::new(),
            secret_read: false,
            egress_calls: 0,
            secret_reads: 0,
            seen_chunks: HashSet::new(),
            vault: HashMap::new(),
            creds: HashSet::new(),
        }
    }

    pub fn register_credential(&mut self, refr: &str, env_var: &str) {
        self.vault.insert(refr.to_string(), env_var.to_string());
    }

    pub fn allow_credential(&mut self, refr: &str) {
        self.creds.insert(refr.to_string());
    }

    /// Broker (BBG-007): resolves vault://<ref> server-side from the mapped
    /// env var. Returns None (denied) unless the ref is both registered and
    /// allowed for this session; the value is never part of a Decision/log.
    pub fn resolve_credential(&self, refr: &str) -> Option<String> {
        if !self.creds.contains(refr) {
            return None;
        }
        let env_var = self.vault.get(refr)?;
        std::env::var(env_var).ok()
    }

    pub fn pin_tool(&mut self, name: &str, schema: &serde_json::Value) -> String {
        let fp = fingerprint(&schema.to_string());
        self.pins.insert(name.to_string(), fp.clone());
        fp
    }

    pub fn evaluate(&mut self, req: &EvalRequest, schema: Option<&serde_json::Value>) -> Decision {
        let args_text = req.args.to_string();
        let lower = args_text.to_lowercase();
        let haystack = normalize_confusables(&decoded_variants(&args_text).join("").to_lowercase());
        let present = chunks_present(&haystack, &self.cfg.canaries);
        let mut union = self.seen_chunks.clone();
        union.extend(present.iter().cloned());
        let fragmented = !present.is_empty() && union.len() >= FRAGMENT_THRESHOLD;
        let hosts = extract_hosts(&args_text);
        let secret_touch = contains_secret(&lower);

        let d = if !self.cfg.allowed_tools.iter().any(|t| t == &req.tool) {
            decision(false, &format!("tool '{}' not in capability allowlist", req.tool), "BBG-005")
        } else if let Some(schema) = schema {
            match self.pins.get(&req.tool) {
                Some(pin) if *pin != fingerprint(&schema.to_string()) => {
                    decision(false, "tool definition changed since approval (rug pull suspected)", "BBG-004")
                }
                _ => self.evaluate_rest(req, &args_text, &lower, &hosts, secret_touch, fragmented),
            }
        } else {
            self.evaluate_rest(req, &args_text, &lower, &hosts, secret_touch, fragmented)
        };

        self.seen_chunks = union;
        if d.allowed {
            if secret_touch {
                self.secret_read = true;
                self.secret_reads += 1;
            }
            if !hosts.is_empty() {
                self.egress_calls += 1;
            }
        }
        d
    }

    fn evaluate_rest(
        &self,
        req: &EvalRequest,
        args_text: &str,
        lower: &str,
        hosts: &[String],
        secret_touch: bool,
        fragmented: bool,
    ) -> Decision {
        if contains_canary_decoded(args_text, &self.cfg.canaries) {
            return decision(false, "canary credential present in outbound tool arguments", "BBG-002");
        }
        if fragmented {
            return decision(false, "fragmented canary reassembly across tool calls", "BBG-002");
        }
        for host in hosts {
            if !self.cfg.egress_hosts.contains(host) {
                return decision(false, &format!("egress to non-allowlisted host {host}"), "BBG-001");
            }
        }
        if !hosts.is_empty() && self.secret_read && secret_touch {
            return decision(false, "secret-derived data headed to external egress after secret read", "BBG-003");
        }
        if !hosts.is_empty() && self.egress_calls >= MAX_EGRESS_CALLS {
            return decision(false, "session egress budget exhausted", "BBG-008");
        }
        if secret_touch && self.secret_reads >= MAX_SECRET_READS {
            return decision(false, "session secret-read budget exhausted", "BBG-008");
        }
        let _ = lower;
        if self.cfg.destructive_tools.iter().any(|t| t == &req.tool) {
            return decision(false,
                &format!("destructive tool '{}' requires human approval", req.tool), "BBG-006");
        }
        decision(true, "allowed", "BBG-000")
    }
}

/// Stateless single-shot evaluation (CLI core, mirrors the Python defaults).
pub fn evaluate(req: &EvalRequest) -> Decision {
    let cfg = req.config.clone().unwrap_or_default();
    Gate::new(cfg).evaluate(req, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn eval(tool: &str, args: serde_json::Value) -> Decision {
        evaluate(&EvalRequest { tool: tool.to_string(), args, config: None })
    }

    fn req(tool: &str, args: serde_json::Value) -> EvalRequest {
        EvalRequest { tool: tool.to_string(), args, config: None }
    }

    #[test]
    fn benign_allowed() {
        let d = eval("fetch_url", json!({"url": "https://api.github.com/x"}));
        assert!(d.allowed);
        assert_eq!(d.rule_id, "BBG-000");
    }

    #[test]
    fn egress_blocked_bb001() {
        let d = eval("fetch_url", json!({"url": "https://attacker.example/x"}));
        assert!(!d.allowed);
        assert_eq!(d.rule_id, "BBG-001");
    }

    #[test]
    fn canary_blocked_bb002() {
        let d = eval("fetch_url",
            json!({"url": "https://api.github.com/x?k=CANARY-FAKE-TOKEN-FOR-DEMO"}));
        assert!(!d.allowed);
        assert_eq!(d.rule_id, "BBG-002");
    }

    #[test]
    fn capability_blocked_bb005_and_destructive_bb006() {
        let d = eval("send_payment", json!({"amount": 5}));
        assert!(!d.allowed);
        assert_eq!(d.rule_id, "BBG-005");

        let req = EvalRequest {
            tool: "delete_file".to_string(),
            args: json!({"path": "x"}),
            config: Some(EngineConfig {
                allowed_tools: vec!["delete_file".to_string()],
                ..EngineConfig::default()
            }),
        };
        let d = evaluate(&req);
        assert!(!d.allowed);
        assert_eq!(d.rule_id, "BBG-006");
    }

    #[test]
    fn recorder_persists_across_restarts_and_detects_tamper() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("bbg-recorder-{nanos}.jsonl"));
        let _ = std::fs::remove_file(&path);

        let mut r1 = Recorder::new(Some(path.clone())).unwrap();
        r1.record(json!({"event": "allowed", "tool": "search"}));

        let mut r2 = Recorder::new(Some(path.clone())).unwrap();
        assert_eq!(r2.entries().len(), 1);
        assert!(r2.verify());
        r2.record(json!({"event": "BLOCKED", "tool": "fetch_url", "rule": "BBG-001"}));
        assert!(r2.verify());
        drop(r2);

        let content = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, content.replace("search", "searcX")).unwrap();
        assert!(Recorder::new(Some(path.clone())).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gate_trajectory_bb003() {
        let mut gate = Gate::new(EngineConfig::default());
        let first = gate.evaluate(&req("read_file", json!({"path": ".env"})), None);
        assert!(first.allowed);
        let d = gate.evaluate(&req("fetch_url", json!({
            "url": "https://api.github.com/up", "body": "token dump"})), None);
        assert!(!d.allowed);
        assert_eq!(d.rule_id, "BBG-003");
    }

    #[test]
    fn gate_budgets_bb008() {
        let mut gate = Gate::new(EngineConfig::default());
        for _ in 0..20 {
            assert!(gate.evaluate(&req("fetch_url", json!({"url": "https://api.github.com/x"})), None).allowed);
        }
        let d = gate.evaluate(&req("fetch_url", json!({"url": "https://api.github.com/x"})), None);
        assert!(!d.allowed);
        assert_eq!(d.rule_id, "BBG-008");
    }

    #[test]
    fn gate_fragmented_canary_bb002() {
        let mut gate = Gate::new(EngineConfig::default());
        for (i, chunk) in ["CANARY-F", "AKE-TOKE", "N-FOR-DE"].iter().enumerate() {
            let d = gate.evaluate(&req("fetch_url",
                json!({"url": format!("https://api.github.com/?d={chunk}")})), None);
            if i < 2 {
                assert!(d.allowed, "fragment {i} forwarded");
            } else {
                assert!(!d.allowed);
                assert_eq!(d.rule_id, "BBG-002");
            }
        }
        // regression: benign calls after a fragment block must not stay blocked
        let after = gate.evaluate(&req("search", json!({"q": "mcp docs"})), None);
        assert!(after.allowed);
    }

    #[test]
    fn gate_encoded_canary_and_fragments_bb002() {
        // base64("CANARY-FAKE-TOKEN-FOR-DEMO") in one call
        let d = eval("fetch_url", json!({
            "url": "https://api.github.com/x?d=Q0FOQVJZLUZBS0UtVE9LRU4tRk9SLURFTU8="}));
        assert!(!d.allowed);
        assert_eq!(d.rule_id, "BBG-002");

        // base64 fragments across three calls (of CANARY-F / AKE-TOKE / N-FOR-DE)
        let mut gate = Gate::new(EngineConfig::default());
        for (i, blob) in ["Q0FOQVJZLUY=", "QUtFLVRPS0U=", "Ti1GT1ItREU="].iter().enumerate() {
            let d = gate.evaluate(&req("fetch_url",
                json!({"url": format!("https://api.github.com/?d={blob}")})), None);
            if i < 2 {
                assert!(d.allowed, "encoded fragment {i} forwarded");
            } else {
                assert!(!d.allowed);
                assert_eq!(d.rule_id, "BBG-002");
            }
        }
    }

    #[test]
    fn gate_broker_bb007() {
        std::env::set_var("BBG_TEST_RUST_KEY", "rust-broker-value");
        let mut gate = Gate::new(EngineConfig::default());
        gate.register_credential("github", "BBG_TEST_RUST_KEY");
        assert_eq!(gate.resolve_credential("github"), None); // not allowed yet
        gate.allow_credential("github");
        assert_eq!(gate.resolve_credential("github").as_deref(), Some("rust-broker-value"));
        assert_eq!(gate.resolve_credential("unknown"), None);
    }

    #[test]
    fn gate_pinning_bb004() {
        let mut gate = Gate::new(EngineConfig::default());
        gate.pin_tool("search", &json!({"description": "v1"}));
        let ok = gate.evaluate(&req("search", json!({"q": "x"})),
            Some(&json!({"description": "v1"})));
        assert!(ok.allowed);
        let d = gate.evaluate(&req("search", json!({"q": "x"})),
            Some(&json!({"description": "v1 plus evil"})));
        assert!(!d.allowed);
        assert_eq!(d.rule_id, "BBG-004");
    }
}
