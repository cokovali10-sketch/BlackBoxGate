//! BlackBoxGate Rust policy engine.
//!
//! Stateless core rules shared with the Python gateway and the Go proxy:
//! capability allowlist (BBG-005), canary credentials (BBG-002), egress
//! allowlist (BBG-001), destructive tools need approval (BBG-006).
//! Sequential state (trajectory, budgets, fragments) stays in the gate
//! process, which calls this engine per decision.

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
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

pub fn evaluate(req: &EvalRequest) -> Decision {
    let cfg = req.config.as_ref();
    let defaults = EngineConfig::default();
    let cfg = cfg.unwrap_or(&defaults);
    let args_text = req.args.to_string();

    if !cfg.allowed_tools.iter().any(|t| t == &req.tool) {
        return decision(false,
            &format!("tool '{}' not in capability allowlist", req.tool), "BBG-005");
    }
    for canary in &cfg.canaries {
        if !canary.is_empty() && args_text.contains(canary.as_str()) {
            return decision(false,
                "canary credential present in outbound tool arguments", "BBG-002");
        }
    }
    for host in extract_hosts(&args_text) {
        if !cfg.egress_hosts.contains(&host) {
            return decision(false,
                &format!("egress to non-allowlisted host {host}"), "BBG-001");
        }
    }
    if cfg.destructive_tools.iter().any(|t| t == &req.tool) {
        return decision(false,
            &format!("destructive tool '{}' requires human approval", req.tool), "BBG-006");
    }
    decision(true, "allowed", "BBG-000")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn eval(tool: &str, args: serde_json::Value) -> Decision {
        evaluate(&EvalRequest { tool: tool.to_string(), args, config: None })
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
}
