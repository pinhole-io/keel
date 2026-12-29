use super::reply_draft;
use crate::engine::TurnClose;
use keel_protocol::{AgentId, SessionId};

#[test]
fn a_list_marker_that_appears_twice_stays_covered() {
    let turn = TurnClose {
        session_id: match SessionId::new("session") {
            Ok(id) => id,
            Err(_) => panic!("session id"),
        },
        agent_id: match AgentId::new("agent") {
            Ok(id) => id,
            Err(_) => panic!("agent id"),
        },
        assistant_text: "Use resolver 2. Members follow.\n\n2. Run the server.\n".to_string(),
        inputs: Vec::new(),
    };
    let draft = match reply_draft(&turn) {
        Ok(draft) => draft,
        Err(_) => panic!("draft"),
    };
    assert!(crate::coverage::cover_draft(&draft).is_ok());
    assert!(
        draft
            .claims
            .iter()
            .any(|claim| claim.text.contains("Run the server"))
    );
}
