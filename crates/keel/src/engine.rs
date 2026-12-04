//! SDK handle. Hosts call `Keel`. The same type implements `Verifier`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use keel_protocol::{
    AgentId, Bounds, Draft, Feedback, ReasonCode, Receipt, SessionId, SourceId, VerificationId,
};
use serde::{Deserialize, Serialize};

use crate::decide::{Decider, Thresholds};
use crate::error::KeelError;
use crate::formula::FunctionLibrary;
use crate::ingest::RawSource;
use crate::policy::{HybridVerifyingKey, Policy, PolicyVerifyingKey};
use crate::quantity::Quantity;
use crate::store::Store;

/// Clock injected so tests do not sleep.
pub trait Clock: Send + Sync {
    /// Current time in milliseconds.
    fn now_ms(&self) -> i64;
}

/// Wall clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        jiff::Timestamp::now().as_millisecond()
    }
}

/// A frozen clock for tests.
pub struct ManualClock {
    /// Milliseconds.
    pub now_ms: AtomicU64,
}

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        i64::try_from(self.now_ms.load(Ordering::Relaxed)).unwrap_or(0)
    }
}

/// Pure invariant check. Deployments supply the rules.
pub trait InvariantChecker: Send + Sync {
    /// Fail when the invariant does not hold.
    fn check(&self, invariant: &str, values: &[Quantity]) -> Result<(), String>;
}

/// Checker that rejects every invariant.
pub struct RejectingChecker;

impl InvariantChecker for RejectingChecker {
    fn check(&self, invariant: &str, _values: &[Quantity]) -> Result<(), String> {
        Err(format!("unknown invariant {invariant}"))
    }
}

/// Side effect for an authorized action.
#[async_trait]
pub trait Executor: Send + Sync {
    /// Run the action. The string is a safe result id.
    async fn execute(
        &self,
        action: &str,
        params: &BTreeMap<String, String>,
    ) -> Result<String, String>;
}

/// Re-read a volatile field. `None` means the live value is unavailable.
#[async_trait]
pub trait VolatileRead: Send + Sync {
    /// Return a replacement source body when the live value can be read.
    async fn refresh(&self, source_id: &str, field: &str) -> Result<Option<RawSource>, String>;
}

/// No live read.
pub struct NoRefresh;

#[async_trait]
impl VolatileRead for NoRefresh {
    async fn refresh(&self, _source_id: &str, _field: &str) -> Result<Option<RawSource>, String> {
        Ok(None)
    }
}

pub(crate) struct Engine {
    pub(crate) store: Arc<dyn Store>,
    pub(crate) decider: Arc<dyn Decider>,
    pub(crate) shadow: Option<Arc<dyn Decider>>,
    pub(crate) policy: Policy,
    pub(crate) functions: FunctionLibrary,
    pub(crate) executors: BTreeMap<String, Arc<dyn Executor>>,
    pub(crate) checker: Arc<dyn InvariantChecker>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) bounds: Bounds,
    pub(crate) thresholds: Thresholds,
    pub(crate) golden_dir: Option<PathBuf>,
    pub(crate) seq: AtomicU64,
    pub(crate) refresh: Arc<dyn VolatileRead>,
}

/// The verification SDK.
#[derive(Clone)]
pub struct Keel {
    pub(crate) engine: Arc<Engine>,
}

/// Builder for [`Keel`].
pub struct Builder {
    store: Option<Arc<dyn Store>>,
    decider: Option<Arc<dyn Decider>>,
    shadow: Option<Arc<dyn Decider>>,
    policy: Option<Policy>,
    key: Option<PolicyVerifyingKey>,
    functions: FunctionLibrary,
    executors: BTreeMap<String, Arc<dyn Executor>>,
    checker: Arc<dyn InvariantChecker>,
    clock: Arc<dyn Clock>,
    bounds: Bounds,
    thresholds: Thresholds,
    golden_dir: Option<PathBuf>,
    refresh: Arc<dyn VolatileRead>,
}

impl Builder {
    /// Start an empty builder.
    pub fn new() -> Self {
        Self {
            store: None,
            decider: None,
            shadow: None,
            policy: None,
            key: None,
            functions: FunctionLibrary::default(),
            executors: BTreeMap::new(),
            checker: Arc::new(RejectingChecker),
            clock: Arc::new(SystemClock),
            bounds: Bounds::default(),
            thresholds: Thresholds::scripted(),
            golden_dir: None,
            refresh: Arc::new(NoRefresh),
        }
    }

    /// Store.
    pub fn store(mut self, store: Arc<dyn Store>) -> Self {
        self.store = Some(store);
        self
    }

    /// Decision model.
    pub fn decider(mut self, decider: Arc<dyn Decider>) -> Self {
        self.decider = Some(decider);
        self
    }

    /// Shadow model. Its choice is stored and does not change the verdict.
    pub fn shadow(mut self, decider: Arc<dyn Decider>) -> Self {
        self.shadow = Some(decider);
        self
    }

    /// Approved policy and the key that must verify it.
    pub fn policy(mut self, policy: Policy, key: VerifyingKey) -> Self {
        self.policy = Some(policy);
        self.key = Some(PolicyVerifyingKey::Ed25519(key));
        self
    }

    /// Approved policy and the hybrid `Ed25519 + ML-DSA-65` key that must verify it.
    pub fn policy_hybrid(mut self, policy: Policy, key: HybridVerifyingKey) -> Self {
        self.policy = Some(policy);
        self.key = Some(PolicyVerifyingKey::Hybrid(key));
        self
    }

    /// Approved policy and either an Ed25519 or hybrid verifying key.
    pub fn policy_with_key(mut self, policy: Policy, key: PolicyVerifyingKey) -> Self {
        self.policy = Some(policy);
        self.key = Some(key);
        self
    }

    /// Register a pure function.
    pub fn function(
        mut self,
        name: impl Into<String>,
        function: crate::formula::RegisteredFunction,
    ) -> Self {
        self.functions.insert(name, function);
        self
    }

    /// Register an action executor.
    pub fn executor(mut self, name: impl Into<String>, executor: Arc<dyn Executor>) -> Self {
        self.executors.insert(name.into(), executor);
        self
    }

    /// Invariant checker.
    pub fn checker(mut self, checker: Arc<dyn InvariantChecker>) -> Self {
        self.checker = checker;
        self
    }

    /// Clock.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Bounds.
    pub fn bounds(mut self, bounds: Bounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// Locked thresholds.
    pub fn thresholds(mut self, thresholds: Thresholds) -> Self {
        self.thresholds = thresholds;
        self
    }

    /// Directory where escalations are written as golden files.
    pub fn golden_dir(mut self, path: PathBuf) -> Self {
        self.golden_dir = Some(path);
        self
    }

    /// Volatile field reader.
    pub fn refresh(mut self, refresh: Arc<dyn VolatileRead>) -> Self {
        self.refresh = refresh;
        self
    }

    /// Build the engine. The policy must verify.
    pub fn build(self) -> Result<Keel, KeelError> {
        let store = self.store.ok_or_else(|| KeelError::Blocked {
            code: ReasonCode::Unsupported,
            detail: "store is required".to_string(),
        })?;
        let decider = self.decider.ok_or_else(|| KeelError::Blocked {
            code: ReasonCode::Unsupported,
            detail: "decider is required".to_string(),
        })?;
        let policy = self.policy.ok_or(KeelError::Signature)?;
        let key = self.key.ok_or(KeelError::Signature)?;
        let verified = match &key {
            PolicyVerifyingKey::Ed25519(ed) => policy.verify_approval(ed),
            PolicyVerifyingKey::Hybrid(hybrid) => policy.verify_hybrid_approval(hybrid),
        };
        if verified.is_err() {
            return Err(KeelError::Signature);
        }
        if self.thresholds.model_id.is_empty() {
            return Err(KeelError::Blocked {
                code: ReasonCode::Unsupported,
                detail: "model id is required".to_string(),
            });
        }
        Ok(Keel {
            engine: Arc::new(Engine {
                store,
                decider,
                shadow: self.shadow,
                policy,
                functions: self.functions,
                executors: self.executors,
                checker: self.checker,
                clock: self.clock,
                bounds: self.bounds,
                thresholds: self.thresholds,
                golden_dir: self.golden_dir,
                seq: AtomicU64::new(1),
                refresh: self.refresh,
            }),
        })
    }
}

impl Default for Builder {
    fn default() -> Self {
        Self::new()
    }
}

impl Keel {
    /// Start a builder.
    pub fn builder() -> Builder {
        Builder::new()
    }
}

/// A tool result to register.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolResult {
    /// Tool name.
    pub tool: String,
    /// Whether the tool succeeded.
    pub ok: bool,
    /// Result body.
    pub body: serde_json::Value,
    /// Session.
    pub session_id: SessionId,
    /// Agent.
    pub agent_id: AgentId,
}

/// A proposed tool call.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProposedCall {
    /// Tool name.
    pub tool: String,
    /// Arguments.
    pub arguments: serde_json::Value,
    /// Session.
    pub session_id: SessionId,
    /// Agent.
    pub agent_id: AgentId,
    /// Draft for a per-call gated tool.
    pub draft: Option<Draft>,
}

/// Before-tool result.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallDecision {
    /// Whether the tool may run.
    pub allowed: bool,
    /// Reason when blocked.
    pub reason: Option<Feedback>,
    /// Receipt when the call was verified on its own.
    pub receipt: Option<Receipt>,
}

/// A turn that wants to finish.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TurnClose {
    /// Session.
    pub session_id: SessionId,
    /// Agent.
    pub agent_id: AgentId,
    /// User-facing text.
    pub assistant_text: String,
    /// Tool sources registered for this conversation.
    #[serde(default)]
    pub inputs: Vec<SourceId>,
}

/// Finish decision.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FinishDecision {
    /// Whether the turn may commit.
    pub allowed: bool,
    /// First failure, when the reply is not verified.
    #[serde(default)]
    pub reason: Option<Feedback>,
    /// Verified plain text. Present only when `allowed` is true.
    #[serde(default)]
    pub rendered_text: Option<String>,
    /// One note per failed sentence.
    #[serde(default)]
    pub feedback: Vec<Feedback>,
    /// Receipt id when the reply is verified.
    #[serde(default)]
    pub verification_id: Option<VerificationId>,
}

/// A subagent handing work back.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChildReturn {
    /// Session.
    pub session_id: SessionId,
    /// Parent.
    pub parent_agent_id: AgentId,
    /// Child.
    pub child_agent_id: AgentId,
    /// Verified receipt, when the child has one.
    pub receipt_id: Option<VerificationId>,
    /// Provisional notes. They are not citable.
    pub notes: Option<String>,
}

/// Subagent return decision.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReturnDecision {
    /// Whether the parent may see the result.
    pub allowed: bool,
    /// Reason when blocked.
    pub reason: Option<Feedback>,
    /// Source id of registered notes.
    pub notes_source: Option<SourceId>,
    /// Citable receipt source when the child reply is verified.
    #[serde(default)]
    pub receipt_source: Option<SourceId>,
}

/// Evidence lookup hit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceHit {
    /// Source.
    pub source_id: SourceId,
    /// Span start.
    pub start: usize,
    /// Span end.
    pub end: usize,
    /// Quote.
    pub quote: String,
    /// Overlap score.
    pub score: u32,
}

/// Query for [`Keel::find_evidence`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidenceQuery {
    /// Topic text.
    pub text: String,
    /// Maximum hits.
    pub limit: usize,
}

/// The host surface. MCP serves these methods and does not add checks.
#[async_trait]
pub trait Verifier: Send + Sync {
    /// Register one source.
    async fn register_source(
        &self,
        raw: RawSource,
    ) -> Result<crate::record::StoredSource, KeelError>;
    /// Judge a draft.
    async fn submit_draft(&self, draft: Draft) -> Result<Receipt, KeelError>;
    /// Fetch a receipt.
    async fn get_receipt(&self, id: &VerificationId) -> Result<Option<Receipt>, KeelError>;
    /// Search citable evidence.
    async fn find_evidence(&self, query: &EvidenceQuery) -> Result<Vec<EvidenceHit>, KeelError>;
    /// Hash a tool result and register it.
    async fn after_tool(
        &self,
        result: ToolResult,
    ) -> Result<crate::record::StoredSource, KeelError>;
    /// Judge a gated tool call.
    async fn before_tool(&self, call: ProposedCall) -> Result<CallDecision, KeelError>;
    /// Block a turn that has no verified receipt for its text.
    async fn before_finish(&self, turn: TurnClose) -> Result<FinishDecision, KeelError>;
    /// Require a verified receipt before a subagent returns.
    async fn before_subagent_return(&self, child: ChildReturn)
    -> Result<ReturnDecision, KeelError>;
}
