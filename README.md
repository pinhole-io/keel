# Keel

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](Cargo.toml)
[![Rust 1.100.1](https://img.shields.io/badge/rust-1.100.1%20(edition%202024)-orange.svg)](rust-toolchain.toml)
[![Protocol keel/1](https://img.shields.io/badge/protocol-keel%2F1-brightgreen.svg)](schemas/v1)

**Closed-world verification SDK and `keel/1` wire protocol for grounded AI claims and actions.**

Keel checks every claim against registered evidence, enforces exact decimal arithmetic, gates side effects with signed human approvals, and emits cryptographically bound receipts.

[Quick start](#quick-start) · [Install](#install) · [Architecture](#architecture) · [Protocol flows](#protocol-flows) · [Daemon and MCP](#daemon-and-mcp-keeld) · [Schemas](#schemas-and-conformance) · [Development](#development)

Writing: [A number in a fluent sentence is still not evidence](https://blog.nyoung.dev/posts/a-number-in-a-sentence-is-not-evidence/)

## Contents

- [Architecture](#architecture)
- [Workspace layout](#workspace-layout)
- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [Verification lanes](#verification-lanes)
- [Protocol flows](#protocol-flows)
- [Daemon and MCP (`keeld`)](#daemon-and-mcp-keeld)
- [Schemas and conformance](#schemas-and-conformance)
- [Examples and pilots](#examples-and-pilots)
- [Security invariants](#security-invariants)
- [Development](#development)
- [License](#license)

## Architecture

Keel splits wire types from engine execution so external pillar libraries integrate without forking the core engine.

```mermaid
flowchart TB
    subgraph pillars [External Pillar Libraries]
        Proxy[MCP Gateway Proxy]
        Approval[Approval Queue and UI]
        Exec[Domain Executors]
        Audit[Offline Auditors]
        Agents[Downstream Agents]
    end

    subgraph waist [keel-protocol: Zero-IO Wire Standard]
        Wire[Draft, Hook, and Action Types]
        JCS[Canonical JSON RFC 8785]
        Env[SignedEnvelope: Receipt, Approval, Handoff]
        Verify[Offline Verifier and Conformance Vectors]
    end

    subgraph sdk [keel: Reference Verification SDK]
        Engine[Claim Lanes, Quantities, Formulas, Policies]
        Hooks[Verifier Trait and SQLite or Memory Store]
    end

    Proxy --> Wire
    Approval --> Env
    Exec --> Wire
    Audit --> Verify
    Agents --> Env
    Wire --> Hooks
    Env --> Hooks
    Hooks --> Engine
```

- **`keel-protocol`** defines zero-I/O wire types, RFC 8785 canonical JSON encoding, and optional offline cryptographic verification.
- **`keel`** implements the verification lanes, policy compiler, persistent SQLite store, in-process hooks, and `RemoteVerifier` client.
- **`keeld`** exposes `Verifier` over a Unix domain socket (`0600`) or stdio MCP.

## Workspace layout

| Path | Role |
| --- | --- |
| [`crates/keel-protocol`](crates/keel-protocol) | `keel/1` wire types, RFC 8785 JCS, `SignedEnvelope`, `TrustPolicy`, JSON Schema generator |
| [`crates/keel`](crates/keel) | Core verification engine, `Keel::builder()`, `Verifier` trait, SQLite/Memory stores, RPC |
| [`crates/keeld`](crates/keeld) | CLI and daemon for policy compile/approve, Unix socket, stdio MCP, and ledger audit |
| [`crates/keel-pilot-books`](crates/keel-pilot-books) | Books pilot binary for JSON rows and number verification |
| [`crates/keel-pilot-ops`](crates/keel-pilot-ops) | Ops pilot binary for per-call leases, volatile reads, and idempotent replay |
| [`crates/keel-pilot-refund`](crates/keel-pilot-refund) | Refund pilot binary for formulas, currency rules, and Rust invariants |
| [`schemas/v1`](schemas/v1) | Exported JSON Schema (Draft 2020-12) files for all `keel/1` wire types |
| [`proofs`](proofs) | Formal Lean invariants for domain rules |

## Requirements

- Rust `1.100.1` (`rust-toolchain.toml` pins the channel, Edition `2024`)
- SQLite is bundled via `rusqlite` when you use `SqliteStore`

## Install

### Full SDK (`keel`)

Add `keel` and `keel-protocol` to your Rust project when you run the verifier in-process or connect to `keeld`:

```toml
[dependencies]
keel = { path = "projects/keel/crates/keel" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

### Wire standard only (`keel-protocol`)

Use `keel-protocol` alone in gateways, approval services, executors, or offline auditors.

Default features omit all cryptography, Tokio, and I/O:

```toml
[dependencies]
keel-protocol = { path = "projects/keel/crates/keel-protocol" }
```

Enable the `crypto` feature for RFC 8785 SHA-256 hashing and offline `Ed25519` or `Ed25519 + ML-DSA-65` verification:

```toml
[dependencies]
keel-protocol = { path = "projects/keel/crates/keel-protocol", features = ["crypto"] }
```

## Quick start

1. Create and sign a `Policy` with an `Ed25519` or hybrid key.
2. Build a `Keel` instance with a store, decider, verifying key, executors, and optional receipt signing key.
3. Register authoritative sources, then submit drafts with `PinnedContext` and `ActionParam::Token`.
4. Inspect the `Receipt` or verify the `SignedEnvelope<Receipt>` offline.

```rust
use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use keel::{
    ActionMode, ActionParam, ActionRequest, ActionRule, Claim, ClaimKind, Draft, DraftId,
    EnvelopeVerifyingKey, Executor, FieldRule, IntentRule, Keel, Limits, MemoryStore,
    PinnedContext, Policy, RECEIPT_DOMAIN, RawBody, RawSource, ScriptedDecider, Status,
    ToolRule, TrustTier, Verifier, verify_envelope,
};
use serde_json::json;

struct RefundExecutor;

#[async_trait]
impl Executor for RefundExecutor {
    async fn execute(&self, _action: &str, params: &BTreeMap<String, String>) -> Result<String, String> {
        Ok(format!("settled:{}", params.get("order_id").map(String::as_str).unwrap_or("unknown")))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policy_key = SigningKey::from_bytes(&[1u8; 32]);
    let receipt_key = SigningKey::from_bytes(&[2u8; 32]);
    let receipt_vk = EnvelopeVerifyingKey::Ed25519(receipt_key.verifying_key());

    let mut policy = Policy {
        policy_id: "refund-v1".to_string(),
        intents: BTreeMap::from([(
            "refund".to_string(),
            IntentRule {
                required_fields: vec!["total".to_string()],
                required_clauses: Vec::new(),
                allow_empty_evidence: false,
                ban_quantities: false,
                ban_actions: false,
            },
        )]),
        formulas: Vec::new(),
        inferences: Vec::new(),
        actions: vec![ActionRule {
            tool: "refund".to_string(),
            mode: ActionMode::DraftOnly,
            lock_scope: vec!["order_id".to_string()],
            min_tier: "authoritative".to_string(),
            amount_param: Some("amount".to_string()),
            auto_limit: Some("100".to_string()),
            approval_limit: Some("500".to_string()),
            hard_limit: Some("1000".to_string()),
            pinned_params: vec!["order_id".to_string()],
            token_params: vec!["amount".to_string()],
            ..ActionRule::default()
        }],
        fields: BTreeMap::from([(
            "total".to_string(),
            FieldRule {
                precision: 2,
                unit: "USD".to_string(),
                volatile: false,
                shelf_life_ms: None,
                locale: Some("us".to_string()),
                scale_log10: None,
                accounting: false,
            },
        )]),
        tools: BTreeMap::from([(
            "refund".to_string(),
            ToolRule {
                tier: "authoritative".to_string(),
                gated: true,
                mode: ActionMode::DraftOnly,
            },
        )]),
        limits: Limits {
            retry_n: 3,
            quarantine_k: 3,
            circuit_window: 100,
            circuit_reject_rate: 0.9,
            lock_timeout_ms: 5_000,
            agent_fail_rate: 0.9,
            stricter_retry_n: 1,
        },
        approval: None,
    };
    policy.sign(&policy_key)?;

    let keel = Keel::builder()
        .store(Arc::new(MemoryStore::default()))
        .decider(Arc::new(ScriptedDecider::permissive()))
        .policy(policy, policy_key.verifying_key())
        .executor("refund", Arc::new(RefundExecutor))
        .receipt_ed25519_key(receipt_key, Some("receipt-1".to_string()))
        .build()?;

    let source = keel
        .register_source(RawSource {
            source_id: Some("order_42".to_string()),
            adapter_id: "billing".to_string(),
            adapter_version: "1".to_string(),
            trust_tier: TrustTier::Authoritative,
            floor_tier: Some(TrustTier::Authoritative),
            citable: true,
            retrieved_at_ms: Some(1_000),
            origins: Vec::new(),
            body: RawBody::Json(json!({ "total": "50.00" })),
        })
        .await?;

    let token_id = &source.numbers[0].token_id;
    let claim_text = format!("Refunding {{{{{token_id}}}}}.");
    let draft = Draft {
        draft_id: DraftId::new("draft_1")?,
        agent_id: keel::AgentId::new("agent_1")?,
        session_id: keel::SessionId::new("sess_1")?,
        parent_agent_id: None,
        intent: keel::IntentId::new("refund")?,
        text: claim_text.clone(),
        claims: vec![Claim {
            claim_id: keel::ClaimId::new("c1")?,
            kind: ClaimKind::Number,
            text: claim_text,
            premises: Vec::new(),
            policy_ref: None,
        }],
        expressions: BTreeMap::new(),
        actions: vec![ActionRequest {
            type_name: "refund".to_string(),
            params: BTreeMap::from([(
                "amount".to_string(),
                ActionParam::Token(keel::TokenId::new(token_id)?),
            )]),
            idempotency_key: "idem_1".to_string(),
            preconditions: vec![keel::ClaimId::new("c1")?],
        }],
        inputs: vec![keel::SourceId::new("order_42")?],
        allow_quarantined: Vec::new(),
    };

    let pinned = PinnedContext {
        by_action: BTreeMap::new(),
        shared: BTreeMap::from([("order_id".to_string(), "ord_42".to_string())]),
    };

    let receipt = keel.submit_draft_with_context(draft, pinned).await?;
    assert_eq!(receipt.status, Status::Verified);

    let signed = keel
        .get_signed_receipt(&receipt.verification_id)
        .await?
        .expect("signed receipt");
    verify_envelope(&signed, RECEIPT_DOMAIN, &receipt_vk)?;
    Ok(())
}
```

## Verification lanes

Every sentence in a `Draft` must map to a `Claim`. Every raw digit in user-facing text must use a `{{n:...}}` or `{{x:...}}` token.

| `ClaimKind` | How Keel verifies it |
| --- | --- |
| `Fact` | Checks source overlap and decider entailment against cited inputs |
| `Number` | Binds exact rational values (`num_rational::BigRational`), precision, and units from `n:` tokens |
| `Identifier`, `Date`, `Ordinal`, `Version` | Verifies verbatim token presence in cited inputs |
| `Computed` | Evaluates whitelisted pure formulas (`x:` tokens) with policy-locked rounding and invariants |
| `Inference` | Verifies cited premise claims and an approved policy clause (`policy_ref`) |

Trust tiers propagate monotonically through `floor_tier`:

- `Provisional`: Agent notes or unverified tool results. Cannot authorize actions.
- `Verified`: Outputs from an earlier verified receipt or admitted handoff.
- `Authoritative`: Human-registered or deterministic system-of-record sources.

## Protocol flows

### 1. Canonical signed envelopes

- `keel_protocol::canonical::canonical_json_bytes` encodes payloads as RFC 8785 (JCS) with UTF-16 key ordering and ES6 numbers.
- `SignedEnvelope<T>` binds `protocol_version` (`"keel/1"`), a domain tag (`RECEIPT_DOMAIN`, `APPROVAL_DOMAIN`, `HANDOFF_DOMAIN`), `payload_hash`, `algorithm`, `signer`, and `signature`.
- Supported algorithms are `Ed25519` and hybrid post-quantum `Ed25519MlDsa65` (`KHPK1` public keys, `KHSG1` signatures).
- `Receipt` binds `policy_id`, `policy_hash`, `draft_hash`, `normalizer_version`, `issued_at_ms`, optional `expires_at_ms`, and `provenance.parent_receipt_hashes`.

### 2. Tiered limits and bound human approvals

1. `ActionRule` defines `auto_limit`, `approval_limit`, `hard_limit`, `approver_role`, `escalation_role`, `never_autonomous`, and `approval_ttl_ms`.
2. Actions that exceed `auto_limit` (or set `never_autonomous`) pause before side effects and emit `ActionAuthorization::RequiresApproval` with an `ApprovalChallenge`.
3. An external approval UI signs an `ApprovalAttestation` bound to `escalation_id`, `verification_id`, `draft_hash`, `action_hash`, `policy_hash`, and `approver_role`.
4. `Verifier::submit_approval` verifies the signature, role, expiry, exact hashes, source validity, and volatile field freshness before calling the executor.

```mermaid
sequenceDiagram
    autonumber
    participant Host as Host / Gateway
    participant Keel as Verifier (keel / keeld)
    participant Approver as Approval Service
    participant Exec as Executor

    Host->>Keel: register_source(RawSource)
    Keel-->>Host: StoredSource (n:token ids)
    Host->>Keel: submit_draft_with_context(Draft, PinnedContext)
    Note over Keel: Verify claims, pinned_params, and action limits
    Keel-->>Host: Receipt (NeedsReview, ApprovalChallenge)

    Host->>Approver: Send ApprovalChallenge (action_hash, required_roles)
    Approver-->>Host: SignedEnvelope~ApprovalAttestation~
    Host->>Keel: submit_approval(attestation)
    Note over Keel: Verify signature, role, expiry, hashes, volatile fields
    Keel->>Exec: execute_checked(action, resolved_params)

    alt Timeout or disconnect
        Exec-->>Keel: ExecutionFailure::Unknown
        Keel-->>Host: Receipt (NeedsReview, ExecutionState::Unknown)
        Note over Host,Keel: Blind retries fail with ReasonCode::ExecutionUnknown
        Host->>Keel: reconcile_action(ExecutionReport)
        Keel-->>Host: Receipt (Verified, ExecutionState::Executed)
    else Clean execution
        Exec-->>Keel: ExecutionOutcome
        Keel-->>Host: Receipt (Verified, ExecutionState::Executed)
    end
```

### 3. Host-pinned parameters and execution reconciliation

- `ActionRule::pinned_params` names keys that the host supplies via `PinnedContext`. Drafts that inject or omit a pinned key fail with `ReasonCode::PinnedParamViolation`.
- `ActionRule::token_params` requires `ActionParam::Token(...)` and rejects raw `ActionParam::Literal(...)` quantities.
- `Executor::execute_checked` distinguishes clean failures (`ExecutionFailure::Failed`) from uncertain timeouts (`ExecutionFailure::Unknown` or `ExecutionFailure::Partial`).
- `ExecutionState::Unknown` and `ExecutionState::Partial` block blind idempotency retries with `ReasonCode::ExecutionUnknown` until the host calls `Verifier::reconcile_action` with an `ExecutionReport`.

### 4. Portable handoffs and agent hooks

`Verifier` exposes unified lifecycle hooks shared across `keel`, `keeld`, and external adapters:

- `after_tool(ToolResult)`: Hashes and stores tool output as a citable source.
- `before_tool(ProposedCall)`: Enforces per-call draft verification with host-supplied `PinnedContext`.
- `before_finish(TurnClose)`: Blocks assistant replies that lack a verified receipt.
- `before_subagent_return(ChildReturn)`: Verifies a child `receipt_id` in the local store or verifies a portable `SignedEnvelope<HandoffEnvelope>` offline against `TrustPolicy`.

Cross-store workflow:

1. Upstream calls `keel.export_handoff(&verification_id)` to emit `SignedEnvelope<HandoffEnvelope>`.
2. Downstream calls `verify_handoff(&envelope, &trust_policy, now_ms)` or `verifier.admit_envelope(envelope)`.
3. `verify_handoff` enforces `accepted_signers`, `accepted_policy_hashes`, `max_receipt_age_ms`, `min_floor_tier`, floor-tier anti-inflation, and `parent_digests` preservation.

```mermaid
sequenceDiagram
    autonumber
    participant Child as Child Host / Upstream Keel
    participant Lead as Lead Host / Downstream Keel

    Child->>Child: before_finish(TurnClose)
    Note over Child: Produce Verified receipt and sign HandoffEnvelope
    Child->>Lead: before_subagent_return(ChildReturn { handoff })
    Note over Lead: verify_handoff(envelope, TrustPolicy, now_ms)
    Note over Lead: Check signer, policy_hash, age, floor_tier, parent_digests
    Lead-->>Lead: Store admitted proof as Verified citable source
    Lead-->>Child: ReturnDecision (allowed: true, receipt_source)
    Lead->>Lead: before_finish(TurnClose { inputs: [receipt_source] })
    Note over Lead: Lead receipt records parent_receipt_hashes
```

## Daemon and MCP (`keeld`)

**Warning:** Store `KEEL_SIGNING_KEY` and `KEEL_VERIFYING_KEY` in environment variables only. Never commit keys into policies, source files, fixtures, or logs.

`keeld` runs the same `Verifier` interface as a single-writer daemon or stdio MCP server.

### CLI commands

```bash
# 1. Compile a policy draft into an unsigned policy JSON
cargo run -p keeld -- compile --input policy_draft.json --output policy.unsigned.json

# 2. Sign the policy using KEEL_SIGNING_KEY (64-char hex Ed25519 seed)
KEEL_SIGNING_KEY=<hex> cargo run -p keeld -- approve --input policy.unsigned.json --output policy.json

# 3. Serve Verifier over a mode-0600 Unix domain socket
KEEL_VERIFYING_KEY=<hex> cargo run -p keeld -- serve --socket /tmp/keel.sock --db keel.db --policy policy.json

# 4. Serve Verifier over stdio MCP
KEEL_VERIFYING_KEY=<hex> cargo run -p keeld -- mcp --db keel.db --policy policy.json

# 5. Verify the SQLite ledger hash chain
cargo run -p keeld -- audit --db keel.db
```

### JSON-RPC methods

`RemoteVerifier` connects to `keeld` over a Unix socket (`RemoteVerifier::connect_unix(&path)`). Both transports expose these methods:

| Method | Purpose |
| --- | --- |
| `register_source` | Ingest and hash a raw text or JSON source |
| `submit_draft`, `submit_draft_with_context` | Verify claims, bind pinned parameters, and run authorized actions |
| `get_receipt`, `get_signed_receipt` | Fetch a receipt or its signed envelope |
| `submit_approval` | Resume or deny a challenged action with a signed `ApprovalAttestation` |
| `reconcile_action` | Reconcile an `Unknown` or `Partial` execution with an `ExecutionReport` |
| `admit_envelope` | Verify and admit a portable `SignedEnvelope<HandoffEnvelope>` |
| `find_evidence` | Search citable source spans |
| `after_tool`, `before_tool`, `before_finish`, `before_subagent_return` | Host lifecycle hooks |

## Schemas and conformance

Checked-in JSON Schemas (Draft 2020-12) live in [`schemas/v1`](schemas/v1) for cross-language pillar libraries:

- `draft.json`, `pinned_context.json`, `hooks.json`
- `receipt.json`, `signed_receipt.json`
- `approval_challenge.json`, `approval_attestation.json`, `signed_approval_attestation.json`
- `execution_report.json`
- `handoff_envelope.json`, `signed_handoff_envelope.json`, `trust_policy.json`

[`crates/keel-protocol/tests/conformance/main.rs`](crates/keel-protocol/tests/conformance/main.rs) verifies schema freshness, RFC 8785 canonical byte vectors, SHA-256 digests, valid `Ed25519` and `Ed25519MlDsa65` envelopes, and negative tamper, domain, version, policy, provenance, and tier-inflation cases.

## Examples and pilots

Run the built-in example and domain pilots from `projects/keel`:

```bash
cargo run -p keel --example spec_draft
cargo run -p keel-pilot-books
cargo run -p keel-pilot-ops
cargo run -p keel-pilot-refund
```

## Security invariants

- **Closed world**: Claims pass only when grounded in registered inputs inside the current verification run.
- **No fail-open paths**: Unsigned policies, tampered envelopes, stale sources, and missing pinned parameters reject cleanly.
- **Safe diagnostics**: `Feedback::detail` and `KeelError` variants carry reason codes, identifiers, and hashes rather than raw source bodies or keys.
- **Bounded inputs**: Structural bounds on draft size, claim count, and source count run before verification and storage writes.

## Development

Run the full verification suite inside `projects/keel`:

```bash
cargo fmt --check
cargo test -p keel-protocol --no-default-features
cargo test -p keel-protocol --features crypto
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
bash scripts/check-max-lines.sh
cargo doc --workspace --no-deps --all-features
```

## License

MIT. See [Cargo.toml](Cargo.toml).
