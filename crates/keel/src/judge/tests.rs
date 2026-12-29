use super::preference_votes;

#[test]
fn a_tie_has_equal_votes() {
    let (left, right) = preference_votes(Some(true), Some(false), None);
    assert_eq!(left, 1);
    assert_eq!(right, 1);
}
