//! Echo the workspace from session/new and the prompt ordinal observed inside
//! that process. Neither value is taken from the submitted task description.
use super::{reply, send};
use serde_json::{Value, json};
use std::io::{self, BufRead};
use std::path::Path;

pub(super) fn serve() {
    let mode = std::env::args().nth(2).unwrap();
    let mut session = String::new();
    let mut prompts = 0;
    let mut model = "test/exact-model";
    for line in io::stdin().lock().lines() {
        let mut request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        if (mode == "foreign-init" && request["method"] == "initialize")
            || (mode == "foreign-session" && request["method"] == "session/new")
        {
            request["id"] = json!(99);
        }
        let params = &request["params"];
        match request["method"].as_str().unwrap() {
            "initialize" => reply(
                &request,
                json!({"protocolVersion":1,"agentCapabilities":{}}),
            ),
            "session/new" => {
                let cwd = Path::new(params["cwd"].as_str().unwrap());
                let workspace = cwd.file_name().unwrap().to_str().unwrap();
                if workspace == "wrong-route" {
                    model = "unexpected/model";
                }
                session = if mode == "blank-session" {
                    " "
                } else {
                    workspace
                }
                .to_owned();
                reply(
                    &request,
                    json!({"sessionId":session,
                    "configOptions":[{"id":"model","currentValue":model}]}),
                );
            }
            "session/set_config_option" => {
                assert_eq!(params["sessionId"], session);
                assert_eq!(params["value"], "test/exact-model");
                reply(
                    &request,
                    json!({"configOptions":[{"id":"model","currentValue":model}]}),
                );
            }
            "session/prompt" => {
                assert_eq!(params["sessionId"], session);
                prompts += 1;
                let prompt = params["prompt"][0]["text"].as_str().unwrap();
                if prompt == "disconnect" {
                    return;
                }
                let text = format!("{session}/{prompts}/{prompt}");
                send(json!({"jsonrpc":"2.0","method":"session/update","params":{
                    "sessionId":session,"update":{"sessionUpdate":"agent_message_chunk",
                    "content":{"type":"text","text":text}}
                }}));
                let stop = if prompt == "interrupt" {
                    "cancelled"
                } else {
                    "end_turn"
                };
                reply(&request, json!({"stopReason":stop}));
            }
            method => panic!("unexpected ACP method {method}"),
        }
    }
}
