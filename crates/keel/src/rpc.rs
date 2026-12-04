//! JSON-RPC for `keeld`. The socket and stdio paths call the same `Verifier`.

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use keel_protocol::{
    ApprovalAttestation, ExecutionReport, HandoffEnvelope, PinnedContext, ReasonCode, Receipt,
    SignedEnvelope, VerificationId,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

use crate::engine::{
    CallDecision, ChildReturn, EvidenceHit, EvidenceQuery, FinishDecision, Keel, ProposedCall,
    ReturnDecision, ToolResult, TurnClose, Verifier,
};
use crate::error::KeelError;
use crate::host::RemoteVerifier;
use crate::ingest::RawSource;
use crate::record::StoredSource;

const MAX_LINE: usize = 4_000_000;
const MAX_REQUESTS: usize = 10_000;

/// Serve `Verifier` on a Unix socket created with mode `0600`.
pub async fn serve_unix(path: &Path, keel: Arc<Keel>) -> Result<(), KeelError> {
    if path.exists() {
        std::fs::remove_file(path).map_err(|err| KeelError::Store(err.to_string()))?;
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| KeelError::Store(err.to_string()))?;
    }
    let listener = UnixListener::bind(path).map_err(|err| KeelError::Store(err.to_string()))?;
    set_owner_mode(path)?;
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|err| KeelError::Store(err.to_string()))?;
        let keel = Arc::clone(&keel);
        tokio::spawn(async move {
            let _ = session(stream, keel).await;
        });
    }
}

/// Serve the same methods on stdio. One process, no TCP listener.
pub async fn serve_stdio(keel: Arc<Keel>) -> Result<(), KeelError> {
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let mut count = 0;
    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|err| KeelError::Store(err.to_string()))?
    {
        count += 1;
        if count > MAX_REQUESTS {
            break;
        }
        let response = handle_line(&keel, &line).await;
        let mut stdout = tokio::io::stdout();
        stdout
            .write_all(response.as_bytes())
            .await
            .map_err(|err| KeelError::Store(err.to_string()))?;
        stdout
            .write_all(b"\n")
            .await
            .map_err(|err| KeelError::Store(err.to_string()))?;
        stdout
            .flush()
            .await
            .map_err(|err| KeelError::Store(err.to_string()))?;
    }
    Ok(())
}

fn set_owner_mode(path: &Path) -> Result<(), KeelError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|err| KeelError::Store(err.to_string()))
}

async fn session(stream: tokio::net::UnixStream, keel: Arc<Keel>) -> Result<(), KeelError> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    let mut count = 0;
    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|err| KeelError::Store(err.to_string()))?
    {
        count += 1;
        if count > MAX_REQUESTS {
            break;
        }
        let response = handle_line(&keel, &line).await;
        write
            .write_all(response.as_bytes())
            .await
            .map_err(|err| KeelError::Store(err.to_string()))?;
        write
            .write_all(b"\n")
            .await
            .map_err(|err| KeelError::Store(err.to_string()))?;
        write
            .flush()
            .await
            .map_err(|err| KeelError::Store(err.to_string()))?;
    }
    Ok(())
}

async fn handle_line(keel: &Keel, line: &str) -> String {
    if line.len() > MAX_LINE {
        return rpc_error(Value::Null, "line exceeds the bound");
    }
    let request: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(_) => return rpc_error(Value::Null, "invalid json"),
    };
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
    match dispatch(keel, method, params).await {
        Ok(result) => rpc_ok(id, result),
        Err(err) => rpc_error(id, &err.to_string()),
    }
}

async fn dispatch(keel: &Keel, method: &str, params: Value) -> Result<Value, KeelError> {
    match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "keeld", "version": "0.1.0" }
        })),
        "tools/list" => Ok(tool_list()),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let result = apply(keel, name, arguments).await?;
            Ok(json!({ "content": [{ "type": "text", "text": result.to_string() }] }))
        }
        other => apply(keel, other, params).await,
    }
}

#[derive(Deserialize)]
struct DraftWithContextParams {
    draft: keel_protocol::Draft,
    #[serde(default)]
    pinned: PinnedContext,
}

async fn apply(keel: &Keel, method: &str, params: Value) -> Result<Value, KeelError> {
    match method {
        "register_source" => to_json(keel.register_source(decode(&params)?).await?),
        "submit_draft" => to_json(keel.submit_draft(decode(&params)?).await?),
        "submit_draft_with_context" => {
            let input: DraftWithContextParams = decode(&params)?;
            to_json(
                keel.submit_draft_with_context(input.draft, input.pinned)
                    .await?,
            )
        }
        "get_receipt" => {
            let id = params.get("id").and_then(Value::as_str).unwrap_or("");
            let id = VerificationId::new(id).map_err(|_| blocked("verification id"))?;
            to_json(keel.get_receipt(&id).await?)
        }
        "get_signed_receipt" => {
            let id = params.get("id").and_then(Value::as_str).unwrap_or("");
            let id = VerificationId::new(id).map_err(|_| blocked("verification id"))?;
            to_json(keel.get_signed_receipt(&id).await?)
        }
        "submit_approval" => to_json(
            keel.submit_approval(decode::<SignedEnvelope<ApprovalAttestation>>(&params)?)
                .await?,
        ),
        "reconcile_action" => to_json(
            keel.reconcile_action(decode::<ExecutionReport>(&params)?)
                .await?,
        ),
        "admit_envelope" => to_json(
            keel.admit_envelope(decode::<SignedEnvelope<HandoffEnvelope>>(&params)?)
                .await?,
        ),
        "find_evidence" => to_json(
            keel.find_evidence(&decode::<EvidenceQuery>(&params)?)
                .await?,
        ),
        "after_tool" => to_json(keel.after_tool(decode(&params)?).await?),
        "before_tool" => to_json(keel.before_tool(decode(&params)?).await?),
        "before_finish" => to_json(keel.before_finish(decode(&params)?).await?),
        "before_subagent_return" => to_json(keel.before_subagent_return(decode(&params)?).await?),
        _ => Err(blocked("unknown method")),
    }
}

fn tool_list() -> Value {
    let names = [
        "register_source",
        "submit_draft",
        "submit_draft_with_context",
        "get_receipt",
        "get_signed_receipt",
        "submit_approval",
        "reconcile_action",
        "admit_envelope",
        "find_evidence",
        "after_tool",
        "before_tool",
        "before_finish",
        "before_subagent_return",
    ];
    let tools: Vec<_> = names
        .iter()
        .map(|name| json!({ "name": name, "inputSchema": { "type": "object" } }))
        .collect();
    json!({ "tools": tools })
}

fn decode<T: serde::de::DeserializeOwned>(params: &Value) -> Result<T, KeelError> {
    serde_json::from_value(params.clone()).map_err(|_| blocked("params"))
}

fn to_json(value: impl Serialize) -> Result<Value, KeelError> {
    serde_json::to_value(value).map_err(|_| KeelError::Store("encode".to_string()))
}

fn blocked(detail: &str) -> KeelError {
    KeelError::Blocked {
        code: ReasonCode::InvalidDraft,
        detail: detail.to_string(),
    }
}

fn rpc_ok(id: Value, result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
}

fn rpc_error(id: Value, message: &str) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": message } })
        .to_string()
}

async fn exchange(path: &Path, method: &str, params: Value) -> Result<Value, KeelError> {
    let stream = tokio::net::UnixStream::connect(path)
        .await
        .map_err(|err| KeelError::Store(err.to_string()))?;
    let (read, mut write) = stream.into_split();
    let mut body =
        json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    body.push('\n');
    write
        .write_all(body.as_bytes())
        .await
        .map_err(|err| KeelError::Store(err.to_string()))?;
    write
        .flush()
        .await
        .map_err(|err| KeelError::Store(err.to_string()))?;
    let mut reader = BufReader::new(read);
    let mut response = String::new();
    reader
        .read_line(&mut response)
        .await
        .map_err(|err| KeelError::Store(err.to_string()))?;
    let value: Value =
        serde_json::from_str(&response).map_err(|_| KeelError::Store("rpc".to_string()))?;
    if let Some(error) = value.get("error") {
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("rpc");
        return Err(KeelError::Store(message.to_string()));
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| KeelError::Store("rpc".to_string()))
}

#[async_trait]
impl Verifier for RemoteVerifier {
    async fn register_source(&self, raw: RawSource) -> Result<StoredSource, KeelError> {
        let value = self.call("register_source", &raw).await?;
        decode(&value)
    }

    async fn submit_draft(
        &self,
        draft: keel_protocol::Draft,
    ) -> Result<keel_protocol::Receipt, KeelError> {
        let value = self.call("submit_draft", &draft).await?;
        decode(&value)
    }

    async fn submit_draft_with_context(
        &self,
        draft: keel_protocol::Draft,
        pinned: PinnedContext,
    ) -> Result<keel_protocol::Receipt, KeelError> {
        let value = self
            .call(
                "submit_draft_with_context",
                &json!({ "draft": draft, "pinned": pinned }),
            )
            .await?;
        decode(&value)
    }

    async fn get_receipt(
        &self,
        id: &VerificationId,
    ) -> Result<Option<keel_protocol::Receipt>, KeelError> {
        let value = self
            .call("get_receipt", &json!({ "id": id.as_str() }))
            .await?;
        decode(&value)
    }

    async fn get_signed_receipt(
        &self,
        id: &VerificationId,
    ) -> Result<Option<SignedEnvelope<Receipt>>, KeelError> {
        let value = self
            .call("get_signed_receipt", &json!({ "id": id.as_str() }))
            .await?;
        decode(&value)
    }

    async fn submit_approval(
        &self,
        attestation: SignedEnvelope<ApprovalAttestation>,
    ) -> Result<Receipt, KeelError> {
        let value = self.call("submit_approval", &attestation).await?;
        decode(&value)
    }

    async fn reconcile_action(&self, report: ExecutionReport) -> Result<Receipt, KeelError> {
        let value = self.call("reconcile_action", &report).await?;
        decode(&value)
    }

    async fn admit_envelope(
        &self,
        envelope: SignedEnvelope<HandoffEnvelope>,
    ) -> Result<StoredSource, KeelError> {
        let value = self.call("admit_envelope", &envelope).await?;
        decode(&value)
    }

    async fn find_evidence(&self, query: &EvidenceQuery) -> Result<Vec<EvidenceHit>, KeelError> {
        let value = self.call("find_evidence", query).await?;
        decode(&value)
    }

    async fn after_tool(&self, result: ToolResult) -> Result<StoredSource, KeelError> {
        match self.call("after_tool", &result).await {
            Ok(value) => decode(&value),
            Err(err) => {
                self.spool_tool(&result.body)?;
                Err(err)
            }
        }
    }

    async fn before_tool(&self, call: ProposedCall) -> Result<CallDecision, KeelError> {
        let value = self.call("before_tool", &call).await?;
        decode(&value)
    }

    async fn before_finish(&self, turn: TurnClose) -> Result<FinishDecision, KeelError> {
        let value = self.call("before_finish", &turn).await?;
        decode(&value)
    }

    async fn before_subagent_return(
        &self,
        child: ChildReturn,
    ) -> Result<ReturnDecision, KeelError> {
        let value = self.call("before_subagent_return", &child).await?;
        decode(&value)
    }
}

impl RemoteVerifier {
    async fn call(&self, method: &str, params: &impl Serialize) -> Result<Value, KeelError> {
        let params =
            serde_json::to_value(params).map_err(|_| KeelError::Store("encode".to_string()))?;
        exchange(&self.socket, method, params).await
    }

    /// Register spooled tool bodies once the socket answers.
    pub async fn flush_spool(&self) -> Result<usize, KeelError> {
        let entries =
            std::fs::read_dir(&self.spool).map_err(|err| KeelError::Store(err.to_string()))?;
        let mut count = 0;
        for entry in entries {
            let entry = entry.map_err(|err| KeelError::Store(err.to_string()))?;
            let bytes =
                std::fs::read(entry.path()).map_err(|err| KeelError::Store(err.to_string()))?;
            let body: Value = serde_json::from_slice(&bytes)
                .map_err(|_| KeelError::Store("spool".to_string()))?;
            let result = ToolResult {
                tool: "spooled".to_string(),
                ok: true,
                body,
                session_id: keel_protocol::SessionId::new("spool")
                    .map_err(|_| blocked("session"))?,
                agent_id: keel_protocol::AgentId::new("spool").map_err(|_| blocked("agent"))?,
            };
            self.call("after_tool", &result).await?;
            std::fs::remove_file(entry.path()).map_err(|err| KeelError::Store(err.to_string()))?;
            count += 1;
        }
        Ok(count)
    }
}
