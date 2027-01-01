//! Test-only ACP peer for process-level adapter checks. No model, network or Worker.
#![forbid(unsafe_code)]

mod dispatch;

use serde_json::{Value, json};
use std::env;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

const SESSION: &str = "isolated-session";

fn send(message: Value) {
    let mut out = io::stdout().lock();
    writeln!(out, "{message}").unwrap();
    out.flush().unwrap();
}

fn reply(request: &Value, result: Value) {
    send(json!({"jsonrpc": "2.0", "id": request["id"], "result": result}));
}

fn main() {
    if env::args().nth(1).as_deref() == Some("dispatch") {
        return dispatch::serve();
    }
    let scenario = env::var("EGOPULSE_READ_ONLY_SCENARIO").expect("fixture scenario");
    let policy: Value =
        serde_json::from_str(&env::var("OPENCODE_CONFIG_CONTENT").unwrap()).unwrap();
    assert_eq!(policy["permission"], json!({"*": "deny"}));
    assert_eq!(policy["tools"], json!({"*": false}));
    assert_eq!(env::var("OPENCODE_DISABLE_PROJECT_CONFIG").unwrap(), "true");
    let config = PathBuf::from(env::var_os("OPENCODE_CONFIG_DIR").unwrap());
    assert_eq!(
        env::current_dir().unwrap().canonicalize().unwrap(),
        config.canonicalize().unwrap()
    );

    let mut lines = io::stdin().lock().lines();
    let mut receive = |method: &str| {
        let request: Value =
            serde_json::from_str(&lines.next().expect("request").unwrap()).unwrap();
        assert_eq!(request["method"], method);
        assert!(request["id"].is_u64());
        request
    };
    reply(
        &receive("initialize"),
        json!({"protocolVersion": 1, "agentCapabilities": {}}),
    );
    reply(&receive("session/new"), json!({"sessionId": SESSION}));
    let select = receive("session/set_config_option");
    assert_eq!(select["params"]["sessionId"], SESSION);
    assert_eq!(select["params"]["value"], "test/exact-model");
    let model = if scenario == "wrong-model" {
        "other/model"
    } else {
        "test/exact-model"
    };
    reply(
        &select,
        json!({"configOptions": [{"id": "model", "currentValue": model}]}),
    );
    if scenario == "wrong-model" {
        return;
    }

    let prompt = receive("session/prompt");
    assert_eq!(prompt["params"]["sessionId"], SESSION);
    match scenario.as_str() {
        "permission" => {
            send(
                json!({"jsonrpc": "2.0", "id": 90, "method": "session/request_permission",
                "params": {"sessionId": SESSION}}),
            );
            // The read-only client must close the process without granting permission.
            assert!(lines.next().is_none());
            return;
        }
        "disconnect" => return,
        "reply" | "oversized" | "other-session" | "interrupted" => {}
        _ => panic!("unexpected scenario"),
    }
    let session = if scenario == "other-session" {
        "foreign"
    } else {
        SESSION
    };
    let text = if scenario == "oversized" {
        "x".repeat(8192)
    } else {
        json!({"reply":"Ready","needs_clarification":false,"intent":null,"sources":[]}).to_string()
    };
    send(
        json!({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": session,
            "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}}
        }}),
    );
    let reason = if scenario == "interrupted" {
        "cancelled"
    } else {
        "end_turn"
    };
    reply(&prompt, json!({"stopReason": reason}));
}
