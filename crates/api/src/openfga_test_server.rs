//! A real OpenFGA server for tests: no stand-in.
//!
//! Each test starts its own `openfga run` with the in-memory datastore and a preshared key,
//! creates a store and writes the authorization model production runs, so every tuple the
//! code writes is validated by the server against that model, and every check is evaluated
//! by it.
//!
//! The binary is `TREATO_TEST_OPENFGA_BIN`, else `openfga` on `PATH` (a release from
//! github.com/openfga/openfga; tested with v1.22.0). Without one, `test_openfga` returns
//! `None` and the test returns, skipped, as the database tests do without a database.
//!
//! `testdata/openfga_model_v1.json` is backendgo `authz/model.fga` (last changed in
//! `15dd215e`, unchanged at `origin/main` `a7466016`, 2026-10-27) through
//! `fga model transform`. When backendgo changes the model, regenerate it:
//! `fga model transform --file ../backendgo/authz/model.fga > crates/api/src/testdata/openfga_model_v1.json`.

#![cfg(test)]

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::{json, Value};

/// The deployed model (schema 1.1), as JSON.
pub const MODEL_V1: &str = include_str!("testdata/openfga_model_v1.json");

const KEY: &str = "treato-test-openfga-key";

/// A running server with one store and the model loaded. Stopped when dropped.
pub struct TestFga {
    child: Option<Child>,
    dir: PathBuf,
    http: reqwest::Client,
    pub base: String,
    pub store_id: String,
    pub model_id: String,
    pub token: String,
}

/// One relationship: `object#relation@user`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FgaTuple {
    pub user: String,
    pub relation: String,
    pub object: String,
}

impl FgaTuple {
    pub fn new(user: &str, relation: &str, object: &str) -> Self {
        Self {
            user: user.into(),
            relation: relation.into(),
            object: object.into(),
        }
    }

    fn json(&self) -> Value {
        json!({"user": self.user, "relation": self.relation, "object": self.object})
    }
}

fn free_port() -> Option<u16> {
    Some(
        std::net::TcpListener::bind("127.0.0.1:0")
            .ok()?
            .local_addr()
            .ok()?
            .port(),
    )
}

/// A server with `MODEL_V1`, or `None` when no OpenFGA binary is available.
pub async fn test_openfga() -> Option<TestFga> {
    let bin = std::env::var("TREATO_TEST_OPENFGA_BIN")
        .ok()
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| "openfga".to_string());
    let (http_port, grpc_port) = (free_port()?, free_port()?);
    // OpenFGA reads `config.yaml` from its working directory; give it an empty one.
    let dir = std::env::temp_dir().join(format!("treato-openfga-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).ok()?;
    let child = Command::new(&bin)
        .current_dir(&dir)
        .args(["run", "--datastore-engine", "memory"])
        .args(["--http-addr", &format!("127.0.0.1:{http_port}")])
        .args(["--grpc-addr", &format!("127.0.0.1:{grpc_port}")])
        .args(["--playground-enabled=false", "--metrics-enabled=false"])
        .args(["--log-level", "error"])
        .args(["--authn-method", "preshared", "--authn-preshared-keys", KEY])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let child = match child {
        Ok(c) => c,
        Err(_) => {
            let _ = std::fs::remove_dir_all(&dir);
            eprintln!("skipped: no OpenFGA binary ({bin})");
            return None;
        }
    };
    let mut fga = TestFga {
        child: Some(child),
        dir,
        http: reqwest::Client::new(),
        base: format!("http://127.0.0.1:{http_port}"),
        store_id: String::new(),
        model_id: String::new(),
        token: KEY.to_string(),
    };
    let mut up = false;
    for _ in 0..100 {
        if let Ok(res) = fga.http.get(format!("{}/healthz", fga.base)).send().await {
            if res.status().is_success() {
                up = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(up, "test OpenFGA did not come up at {}", fga.base);

    let store = fga.post("/stores", json!({"name": "treato-test"})).await;
    fga.store_id = store["id"].as_str().expect("store id").to_string();
    let model: Value = serde_json::from_str(MODEL_V1).expect("model JSON");
    let written = fga
        .post(
            &format!("/stores/{}/authorization-models", fga.store_id),
            model,
        )
        .await;
    fga.model_id = written["authorization_model_id"]
        .as_str()
        .expect("model id")
        .to_string();
    Some(fga)
}

impl TestFga {
    async fn post(&self, path: &str, body: Value) -> Value {
        let res = self
            .http
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .expect("OpenFGA request");
        let status = res.status();
        let body: Value = res.json().await.unwrap_or(Value::Null);
        assert!(status.is_success(), "OpenFGA {path}: {status} {body}");
        body
    }

    /// Write tuples directly, as another writer would. The server validates them.
    pub async fn write(&self, tuples: &[FgaTuple]) {
        self.post(
            &format!("/stores/{}/write", self.store_id),
            json!({
                "authorization_model_id": self.model_id,
                "writes": {"tuple_keys": tuples.iter().map(FgaTuple::json).collect::<Vec<_>>()},
            }),
        )
        .await;
    }

    /// Every tuple in the store, sorted.
    pub async fn tuples(&self) -> Vec<FgaTuple> {
        let mut out = Vec::new();
        let mut token = String::new();
        loop {
            let mut body = json!({"page_size": 100});
            if !token.is_empty() {
                body["continuation_token"] = json!(token);
            }
            let page = self
                .post(&format!("/stores/{}/read", self.store_id), body)
                .await;
            for t in page["tuples"].as_array().into_iter().flatten() {
                let k = &t["key"];
                out.push(FgaTuple::new(
                    k["user"].as_str().unwrap_or_default(),
                    k["relation"].as_str().unwrap_or_default(),
                    k["object"].as_str().unwrap_or_default(),
                ));
            }
            token = page["continuation_token"]
                .as_str()
                .unwrap_or("")
                .to_string();
            if token.is_empty() {
                out.sort();
                return out;
            }
        }
    }

    /// The server's answer to `user` `relation` `object`, through the model.
    pub async fn check(&self, user: &str, relation: &str, object: &str) -> bool {
        let res = self
            .post(
                &format!("/stores/{}/check", self.store_id),
                json!({
                    "authorization_model_id": self.model_id,
                    "tuple_key": {"user": user, "relation": relation, "object": object},
                }),
            )
            .await;
        res["allowed"].as_bool().unwrap_or(false)
    }

    /// Stop the server, for outage tests. Calls to it then fail to connect.
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for TestFga {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
