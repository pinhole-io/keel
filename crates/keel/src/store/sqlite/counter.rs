use super::*;

pub(super) fn load_case(
    conn: &Connection,
    column: &str,
    value: &str,
) -> Result<Option<StoredCase>, StoreError> {
    let sql = format!("SELECT body FROM cases WHERE {column} = ?1");
    let body: Option<String> = conn
        .query_row(&sql, [value], |row| row.get(0))
        .optional()
        .map_err(|err| StoreError::Backend(err.to_string()))?;
    body.map(|body| serde_json::from_str(&body).map_err(|err| StoreError::Backend(err.to_string())))
        .transpose()
}

pub(super) fn load_all(conn: &Connection) -> Result<Vec<StoredCase>, StoreError> {
    let mut stmt = conn
        .prepare("SELECT body FROM cases")
        .map_err(|err| StoreError::Backend(err.to_string()))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|err| StoreError::Backend(err.to_string()))?;
    let mut out = Vec::new();
    for row in rows {
        let body = row.map_err(|err| StoreError::Backend(err.to_string()))?;
        out.push(serde_json::from_str(&body).map_err(|err| StoreError::Backend(err.to_string()))?);
    }
    Ok(out)
}

pub(super) fn read_counter(
    conn: &Connection,
    kind: &str,
    id: &str,
) -> Result<(u64, u64), StoreError> {
    let row: Option<(i64, i64)> = conn
        .query_row(
            "SELECT accepts, rejects FROM counters WHERE kind = ?1 AND id = ?2",
            params![kind, id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|err| StoreError::Backend(err.to_string()))?;
    let Some((accepts, rejects)) = row else {
        return Ok((0, 0));
    };
    Ok((
        u64::try_from(accepts).unwrap_or(0),
        u64::try_from(rejects).unwrap_or(0),
    ))
}
