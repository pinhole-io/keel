//! SDK handle. Hosts call `Keel`. The same type implements `Verifier`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use keel_protocol::{
    ApprovalAttestation, Bounds, Draft, EnvelopeSigningKey, EnvelopeVerifyingKey, ExecutionReport,
    HandoffEnvelope, PinnedContext, ReasonCode, Receipt, SignedEnvelope, TrustPolicy,
    VerificationId,
};

pub use keel_protocol::{
    CallDecision, ChildReturn, EvidenceHit, EvidenceQuery, FinishDecision, ProposedCall,
    ReturnDecision, ToolResult, TurnClose,
};

use crate::decide::{Decider, Thresholds};
use crate::error::KeelError;
use crate::formula::FunctionLibrary;
use crate::ingest::RawSource;
use crate::policy::{HybridSigningKey, HybridVerifyingKey, Policy, PolicyVerifyingKey};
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

/// Outcome returned by [`Executor::execute_checked`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionOutcome {
    /// Safe result note or identifier.
    pub note: String,
    /// Optional downstream provider request id.
    pub downstream_request_id: Option<String>,
}

/// Failure modes for [`Executor::execute_checked`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutionFailure {
    /// Downstream confirmed the action did not run or failed cleanly.
    Failed(String),
    /// Transport timed out or disconnected; whether the side effect ran is unknown.
    Unknown(String),
    /// Downstream completed only part of a composite operation.
    Partial(String),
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

    /// Run the action and distinguish clean failures from `Unknown` or `Partial` timeouts.
    async fn execute_checked(
        &self,
        action: &str,
        params: &BTreeMap<String, String>,
    ) -> Result<ExecutionOutcome, ExecutionFailure> {
        self.execute(action, params)
            .await
            .map(|note| ExecutionOutcome {
                note,
                downstream_request_id: None,
            })
            .map_err(ExecutionFailure::Failed)
    }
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
    pub(crate) receipt_signer: Option<Arc<EnvelopeSigningKey>>,
    pub(crate) receipt_key_id: Option<String>,
    pub(crate) receipt_ttl_ms: Option<u64>,
    pub(crate) approval_verifiers: Vec<EnvelopeVerifyingKey>,
    pub(crate) approval_ttl_ms: u64,
    pub(crate) trust_policy: TrustPolicy,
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
    receipt_signer: Option<Arc<EnvelopeSigningKey>>,
    receipt_key_id: Option<String>,
    receipt_ttl_ms: Option<u64>,
    approval_verifiers: Vec<EnvelopeVerifyingKey>,
    approval_ttl_ms: u64,
    trust_policy: TrustPolicy,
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
            receipt_signer: None,
            receipt_key_id: None,
            receipt_ttl_ms: None,
            approval_verifiers: Vec::new(),
            approval_ttl_ms: 900_000,
            trust_policy: TrustPolicy::default(),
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
        self.key = Some(PolicyVerifyingKey::Hybrid(Box::new(key)));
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

    /// Signing key used to emit signed receipts and handoff envelopes.
    pub fn receipt_signer(mut self, key: EnvelopeSigningKey, key_id: Option<String>) -> Self {
        self.receipt_signer = Some(Arc::new(key));
        self.receipt_key_id = key_id;
        self
    }

    /// Convenience helper for an Ed25519 receipt signing key.
    pub fn receipt_ed25519_key(self, key: SigningKey, key_id: Option<String>) -> Self {
        self.receipt_signer(EnvelopeSigningKey::Ed25519(key), key_id)
    }

    /// Convenience helper for a hybrid `Ed25519 + ML-DSA-65` receipt signing key.
    pub fn receipt_hybrid_key(self, key: HybridSigningKey, key_id: Option<String>) -> Self {
        self.receipt_signer(EnvelopeSigningKey::Hybrid(key), key_id)
    }

    /// Add an `Ed25519 + ML-DSA-65` hybrid verifying key accepted for signed approvals.
    pub fn approval_hybrid_key(self, key: HybridVerifyingKey) -> Self {
        self.approval_verifier(EnvelopeVerifyingKey::Hybrid(Box::new(key)))
    }

    /// Optional time-to-live in milliseconds placed on emitted receipts.
    pub fn receipt_ttl_ms(mut self, ttl_ms: Option<u64>) -> Self {
        self.receipt_ttl_ms = ttl_ms;
        self
    }

    /// Add a verifying key accepted for signed human approval attestations.
    pub fn approval_verifier(mut self, key: EnvelopeVerifyingKey) -> Self {
        self.approval_verifiers.push(key);
        self
    }

    /// Add an Ed25519 verifying key accepted for signed human approval attestations.
    pub fn approval_ed25519_key(self, key: VerifyingKey) -> Self {
        self.approval_verifier(EnvelopeVerifyingKey::Ed25519(key))
    }

    /// Default TTL in milliseconds for approval challenges when not overridden by `ActionRule`.
    pub fn approval_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.approval_ttl_ms = ttl_ms;
        self
    }

    /// Consumer trust policy used when admitting external [`HandoffEnvelope`] proofs.
    pub fn trust_policy(mut self, trust_policy: TrustPolicy) -> Self {
        self.trust_policy = trust_policy;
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
                receipt_signer: self.receipt_signer,
                receipt_key_id: self.receipt_key_id,
                receipt_ttl_ms: self.receipt_ttl_ms,
                approval_verifiers: self.approval_verifiers,
                approval_ttl_ms: self.approval_ttl_ms,
                trust_policy: self.trust_policy,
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
    /// Judge a draft alongside host-pinned action parameters.
    async fn submit_draft_with_context(
        &self,
        draft: Draft,
        pinned: PinnedContext,
    ) -> Result<Receipt, KeelError>;
    /// Fetch a receipt.
    async fn get_receipt(&self, id: &VerificationId) -> Result<Option<Receipt>, KeelError>;
    /// Fetch a signed receipt envelope when a receipt signing key was configured.
    async fn get_signed_receipt(
        &self,
        id: &VerificationId,
    ) -> Result<Option<SignedEnvelope<Receipt>>, KeelError>;
    /// Submit a signed human approval attestation to resume or deny a challenged action.
    async fn submit_approval(
        &self,
        attestation: SignedEnvelope<ApprovalAttestation>,
    ) -> Result<Receipt, KeelError>;
    /// Reconcile an `Unknown` or `Partial` action execution with an external outcome report.
    async fn reconcile_action(&self, report: ExecutionReport) -> Result<Receipt, KeelError>;
    /// Verify a portable handoff envelope offline and admit it as a citable source.
    async fn admit_envelope(
        &self,
        envelope: SignedEnvelope<HandoffEnvelope>,
    ) -> Result<crate::record::StoredSource, KeelError>;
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
