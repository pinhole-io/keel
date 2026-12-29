use super::*;

#[tokio::test]
async fn remote_rpc_supports_new_protocol_methods() {
    let policy_key = SigningKey::from_bytes(&[10u8; 32]);
    let receipt_key = SigningKey::from_bytes(&[11u8; 32]);
    let exec = Arc::new(RecordingExec::new(ExecMode::Ok));
    let keel = Arc::new(must(
        Keel::builder()
            .store(Arc::new(MemoryStore::default()))
            .decider(Arc::new(ScriptedDecider::permissive()))
            .policy(
                refund_policy(&policy_key, false),
                policy_key.verifying_key(),
            )
            .executor("refund", Arc::clone(&exec) as Arc<dyn Executor>)
            .receipt_ed25519_key(receipt_key, None)
            .build(),
    ));

    let temp = std::env::temp_dir().join(format!("keel_rpc_test_{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&temp);
    let sock_srv = temp.clone();
    let server_handle = tokio::spawn(async move {
        let _ = serve_unix(&sock_srv, keel).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;

    let remote = RemoteVerifier {
        socket: temp.clone(),
        spool: std::env::temp_dir().join(format!("keel_rpc_spool_{}", std::process::id())),
        fallback: None,
    };

    let stored = must(
        remote
            .register_source(RawSource {
                source_id: Some("src_rpc".to_string()),
                adapter_id: "billing".to_string(),
                adapter_version: "1".to_string(),
                trust_tier: TrustTier::Authoritative,
                floor_tier: Some(TrustTier::Authoritative),
                citable: true,
                retrieved_at_ms: Some(1),
                origins: Vec::new(),
                body: RawBody::Json(json!({ "total": "40.00" })),
            })
            .await,
    );
    let tok = stored.numbers[0].token_id.clone();
    let receipt = must(
        remote
            .submit_draft_with_context(
                refund_draft("d_rpc", "src_rpc", &tok, "idem_rpc"),
                default_pinned(),
            )
            .await,
    );
    assert_eq!(receipt.status, Status::Verified);
    let signed = must(remote.get_signed_receipt(&receipt.verification_id).await);
    assert!(signed.is_some());

    server_handle.abort();
    let _ = std::fs::remove_file(&temp);
}
