//! CLI: reads one EvalRequest JSON object from stdin, prints one Decision JSON.
//!   echo '{"tool":"fetch_url","args":{"url":"https://evil.example/x"}}' | bbg-engine

use std::io::Read;

fn main() {
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() {
        std::process::exit(2);
    }
    let req: blackboxgate_engine::EvalRequest = match serde_json::from_str(&input) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("invalid request JSON: {e}");
            std::process::exit(2);
        }
    };
    let decision = blackboxgate_engine::evaluate(&req);
    match serde_json::to_string(&decision) {
        Ok(out) => println!("{out}"),
        Err(e) => {
            eprintln!("serialize decision: {e}");
            std::process::exit(2);
        }
    }
}
