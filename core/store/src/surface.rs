//! Surface graph persistence (deduplicated nodes/edges) and discovery sessions.

use hound_types::surface::{
    DiscoveryRequest, DiscoverySession, DiscoveryStats, EdgeKind, GraphFilter, NodeAuthz,
    NodeDetail, NodeKind, SessionState, SurfaceEdge, SurfaceGraph, SurfaceNode,
};
use hound_types::{new_id, time::now_rfc3339};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde_json::Value;

use crate::{Result, Store, StoreError};

const NODE_COLS: &str = "id, project_id, kind, canonical_key, label, attrs_json, authz, first_seen, last_seen, provenance";

fn corrupt(e: impl ToString) -> StoreError {
    StoreError::Corrupt(e.to_string())
}

fn node_row(r: &Row<'_>) -> rusqlite::Result<[String; 10]> {
    Ok([
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
    ])
}

fn node_from(c: [String; 10]) -> Result<SurfaceNode> {
    let [id, project_id, kind, canonical_key, label, attrs, authz, first_seen, last_seen, provenance] =
        c;
    Ok(SurfaceNode {
        kind: NodeKind::parse(&kind).ok_or_else(|| corrupt("node kind"))?,
        authz: NodeAuthz::parse(&authz).ok_or_else(|| corrupt("node authz"))?,
        attrs: serde_json::from_str(&attrs).map_err(corrupt)?,
        provenance: serde_json::from_str(&provenance).map_err(corrupt)?,
        id,
        project_id,
        canonical_key,
        label,
        first_seen,
        last_seen,
    })
}

fn get_node(conn: &Connection, id: &str) -> Result<SurfaceNode> {
    let row = conn
        .query_row(
            &format!("SELECT {NODE_COLS} FROM surface_nodes WHERE id = ?1"),
            [id],
            node_row,
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("node {id}")))?;
    node_from(row)
}

fn edge_from(r: &Row<'_>) -> rusqlite::Result<(String, String, String, String, String)> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
}

fn edge(t: (String, String, String, String, String)) -> Result<SurfaceEdge> {
    Ok(SurfaceEdge {
        id: t.0,
        src: t.1,
        dst: t.2,
        kind: EdgeKind::parse(&t.3).ok_or_else(|| corrupt("edge kind"))?,
        first_seen: t.4,
    })
}

/// Shallow-merge `patch` into `base` (both JSON objects).
fn merge(base: &mut Value, patch: &Value) {
    if let (Some(b), Some(p)) = (base.as_object_mut(), patch.as_object()) {
        for (k, v) in p {
            b.insert(k.clone(), v.clone());
        }
    }
}

pub struct NodeUpsert<'a> {
    pub project_id: &'a str,
    pub kind: NodeKind,
    pub canonical_key: &'a str,
    pub label: &'a str,
    /// Merged into existing attributes.
    pub attrs: Value,
    /// `None` keeps the existing status (new nodes default to `unknown`).
    pub authz: Option<NodeAuthz>,
    /// Kept from the first sighting; later sightings only update `last_seen`.
    pub provenance: Value,
}

impl Store {
    /// Insert or update a node by `(project, kind, canonical_key)`. Returns `(id, created)`.
    pub fn upsert_node(&self, n: &NodeUpsert<'_>) -> Result<(String, bool)> {
        let conn = self.conn();
        let now = now_rfc3339();
        let existing: Option<(String, String)> = conn
            .query_row(
                "SELECT id, attrs_json FROM surface_nodes WHERE project_id = ?1 AND kind = ?2 AND canonical_key = ?3",
                params![n.project_id, n.kind.as_str(), n.canonical_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match existing {
            Some((id, attrs)) => {
                let mut a: Value = serde_json::from_str(&attrs).map_err(corrupt)?;
                merge(&mut a, &n.attrs);
                conn.execute(
                    "UPDATE surface_nodes SET attrs_json = ?2, last_seen = ?3, authz = COALESCE(?4, authz) WHERE id = ?1",
                    params![id, a.to_string(), now, n.authz.map(|z| z.as_str())],
                )?;
                Ok((id, false))
            }
            None => {
                let id = new_id();
                let mut a = serde_json::json!({});
                merge(&mut a, &n.attrs);
                conn.execute(
                    "INSERT INTO surface_nodes (id, project_id, kind, canonical_key, label, attrs_json, authz, confidence, first_seen, last_seen, provenance)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1.0, ?8, ?8, ?9)",
                    params![
                        id,
                        n.project_id,
                        n.kind.as_str(),
                        n.canonical_key,
                        n.label,
                        a.to_string(),
                        n.authz.unwrap_or(NodeAuthz::Unknown).as_str(),
                        now,
                        n.provenance.to_string()
                    ],
                )?;
                Ok((id, true))
            }
        }
    }

    /// Insert an edge if new. Returns whether it was created.
    pub fn upsert_edge(
        &self,
        project_id: &str,
        src: &str,
        dst: &str,
        kind: EdgeKind,
        provenance: &Value,
    ) -> Result<bool> {
        if src == dst {
            return Ok(false);
        }
        let n = self.conn().execute(
            "INSERT OR IGNORE INTO surface_edges (id, project_id, src, dst, kind, attrs_json, provenance, first_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, '{}', ?6, ?7)",
            params![new_id(), project_id, src, dst, kind.as_str(), provenance.to_string(), now_rfc3339()],
        )?;
        Ok(n > 0)
    }

    pub fn surface_graph(&self, project_id: &str, f: &GraphFilter) -> Result<SurfaceGraph> {
        let conn = self.conn();
        let total_nodes: u32 = conn.query_row(
            "SELECT COUNT(*) FROM surface_nodes WHERE project_id = ?1",
            [project_id],
            |r| r.get(0),
        )?;
        let limit = if f.limit == 0 {
            2000
        } else {
            f.limit.min(20_000)
        };
        let mut sql = format!("SELECT {NODE_COLS} FROM surface_nodes WHERE project_id = ?1");
        let mut args: Vec<String> = vec![project_id.to_owned()];
        let mut in_list = |col: &str, vals: Vec<&str>, sql: &mut String| {
            if !vals.is_empty() {
                let marks: Vec<String> = vals
                    .iter()
                    .map(|v| {
                        args.push((*v).to_owned());
                        format!("?{}", args.len())
                    })
                    .collect();
                sql.push_str(&format!(" AND {col} IN ({})", marks.join(", ")));
            }
        };
        in_list(
            "kind",
            f.kinds.iter().map(|k| k.as_str()).collect(),
            &mut sql,
        );
        in_list(
            "authz",
            f.authz.iter().map(|k| k.as_str()).collect(),
            &mut sql,
        );
        if let Some(s) = f
            .search
            .as_ref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            args.push(format!("%{}%", s.replace(['%', '_'], "")));
            sql.push_str(&format!(" AND label LIKE ?{}", args.len()));
        }
        sql.push_str(&format!(" ORDER BY kind, label LIMIT {}", limit + 1));
        let mut st = conn.prepare(&sql)?;
        let rows = st
            .query_map(rusqlite::params_from_iter(args.iter()), node_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let truncated = rows.len() as u32 > limit;
        let nodes: Vec<SurfaceNode> = rows
            .into_iter()
            .take(limit as usize)
            .map(node_from)
            .collect::<Result<_>>()?;
        let ids: std::collections::HashSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
        let mut st = conn.prepare(
            "SELECT id, src, dst, kind, first_seen FROM surface_edges WHERE project_id = ?1",
        )?;
        let edges = st
            .query_map([project_id], edge_from)?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .filter(|e| ids.contains(e.1.as_str()) && ids.contains(e.2.as_str()))
            .map(edge)
            .collect::<Result<Vec<_>>>()?;
        Ok(SurfaceGraph {
            nodes,
            edges,
            total_nodes,
            truncated,
        })
    }

    pub fn node_detail(&self, node_id: &str) -> Result<NodeDetail> {
        let conn = self.conn();
        let node = get_node(&conn, node_id)?;
        let side = |sql: &str| -> Result<Vec<(SurfaceEdge, SurfaceNode)>> {
            let mut st = conn.prepare(sql)?;
            let rows = st
                .query_map([node_id], edge_from)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows.into_iter()
                .take(200)
                .map(|t| {
                    let other = if t.1 == node_id {
                        t.2.clone()
                    } else {
                        t.1.clone()
                    };
                    Ok((edge(t)?, get_node(&conn, &other)?))
                })
                .collect()
        };
        let incoming = side("SELECT id, src, dst, kind, first_seen FROM surface_edges WHERE dst = ?1 ORDER BY first_seen")?;
        let outgoing = side("SELECT id, src, dst, kind, first_seen FROM surface_edges WHERE src = ?1 ORDER BY first_seen")?;
        Ok(NodeDetail {
            node,
            incoming,
            outgoing,
        })
    }

    // ── Discovery sessions ────────────────────────────────────────────────

    pub fn create_session(
        &self,
        req: &DiscoveryRequest,
        policy_version: &str,
    ) -> Result<DiscoverySession> {
        let id = new_id();
        let now = now_rfc3339();
        let blob = serde_json::json!({"kind": "discovery", "request": req, "stats": DiscoveryStats::default()});
        self.conn().execute(
            "INSERT INTO sessions (id, project_id, state, policy_version, budgets_json, stop_reason, started_at, ended_at)
             VALUES (?1, ?2, 'running', ?3, ?4, NULL, ?5, NULL)",
            params![id, req.project_id, policy_version, blob.to_string(), now],
        )?;
        self.get_session(&id)
    }

    pub fn update_session(
        &self,
        id: &str,
        state: SessionState,
        stats: &DiscoveryStats,
        stop_reason: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn();
        let blob: String = conn.query_row(
            "SELECT budgets_json FROM sessions WHERE id = ?1",
            [id],
            |r| r.get(0),
        )?;
        let mut v: Value = serde_json::from_str(&blob).map_err(corrupt)?;
        v["stats"] = serde_json::to_value(stats).map_err(corrupt)?;
        let ended = (state != SessionState::Running).then(now_rfc3339);
        conn.execute(
            "UPDATE sessions SET state = ?2, budgets_json = ?3, stop_reason = ?4, ended_at = ?5 WHERE id = ?1",
            params![id, state.as_str(), v.to_string(), stop_reason, ended],
        )?;
        Ok(())
    }

    pub fn get_session(&self, id: &str) -> Result<DiscoverySession> {
        self.list_sessions_where("id = ?1", id)?
            .into_iter()
            .next()
            .ok_or_else(|| StoreError::NotFound(format!("session {id}")))
    }

    pub fn list_sessions(&self, project_id: &str) -> Result<Vec<DiscoverySession>> {
        self.list_sessions_where("project_id = ?1", project_id)
    }

    /// Sessions left `running` by a crash or forced quit are marked failed at startup.
    pub fn fail_orphaned_sessions(&self) -> Result<u32> {
        Ok(self.conn().execute(
            "UPDATE sessions SET state = 'failed', stop_reason = 'HOUND stopped while this session was running', ended_at = ?1
             WHERE state = 'running'",
            [now_rfc3339()],
        )? as u32)
    }

    fn list_sessions_where(&self, cond: &str, arg: &str) -> Result<Vec<DiscoverySession>> {
        let conn = self.conn();
        let mut st = conn.prepare(&format!(
            "SELECT id, project_id, state, policy_version, budgets_json, stop_reason, started_at, ended_at FROM sessions
             WHERE {cond} ORDER BY started_at DESC LIMIT 50"
        ))?;
        let rows = st
            .query_map([arg], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter()
            .map(
                |(
                    id,
                    project_id,
                    state,
                    policy_version,
                    blob,
                    stop_reason,
                    started_at,
                    ended_at,
                )| {
                    let v: Value = serde_json::from_str(&blob).map_err(corrupt)?;
                    Ok(DiscoverySession {
                        state: SessionState::parse(&state)
                            .ok_or_else(|| corrupt("session state"))?,
                        request: serde_json::from_value(v["request"].clone()).map_err(corrupt)?,
                        stats: serde_json::from_value(v["stats"].clone()).unwrap_or_default(),
                        id,
                        project_id,
                        policy_version,
                        stop_reason,
                        started_at,
                        ended_at,
                    })
                },
            )
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hound_types::project::NewProject;
    use serde_json::json;

    fn setup() -> (Store, String) {
        let s = Store::open_in_memory().unwrap();
        let p = s
            .create_project(&NewProject {
                name: "P".into(),
                program_name: None,
                program_url: None,
                platform: None,
                notes: None,
                authorization: None,
            })
            .unwrap();
        (s, p.id)
    }

    fn up<'a>(
        p: &'a str,
        kind: NodeKind,
        key: &'a str,
        attrs: Value,
        authz: Option<NodeAuthz>,
    ) -> NodeUpsert<'a> {
        NodeUpsert {
            project_id: p,
            kind,
            canonical_key: key,
            label: key,
            attrs,
            authz,
            provenance: json!({"source": "test"}),
        }
    }

    #[test]
    fn nodes_deduplicate_and_merge_attributes() {
        let (s, p) = setup();
        let (a, created) = s
            .upsert_node(&up(
                &p,
                NodeKind::Endpoint,
                "https://a.example/x",
                json!({"status": 200}),
                Some(NodeAuthz::InScope),
            ))
            .unwrap();
        assert!(created);
        let (b, created) = s
            .upsert_node(&up(
                &p,
                NodeKind::Endpoint,
                "https://a.example/x",
                json!({"title": "X"}),
                None,
            ))
            .unwrap();
        assert!(!created);
        assert_eq!(a, b);
        let g = s.surface_graph(&p, &GraphFilter::default()).unwrap();
        assert_eq!(g.nodes.len(), 1);
        assert_eq!(g.nodes[0].attrs, json!({"status": 200, "title": "X"}));
        assert_eq!(
            g.nodes[0].authz,
            NodeAuthz::InScope,
            "None keeps the existing status"
        );
    }

    #[test]
    fn edges_deduplicate_and_filters_work() {
        let (s, p) = setup();
        let (h, _) = s
            .upsert_node(&up(
                &p,
                NodeKind::Host,
                "a.example",
                json!({}),
                Some(NodeAuthz::InScope),
            ))
            .unwrap();
        let (e, _) = s
            .upsert_node(&up(
                &p,
                NodeKind::Endpoint,
                "https://a.example/",
                json!({}),
                Some(NodeAuthz::InScope),
            ))
            .unwrap();
        let (o, _) = s
            .upsert_node(&up(
                &p,
                NodeKind::Endpoint,
                "https://evil.example/",
                json!({}),
                Some(NodeAuthz::OutOfScope),
            ))
            .unwrap();
        assert!(s
            .upsert_edge(&p, &h, &e, EdgeKind::Contains, &json!({}))
            .unwrap());
        assert!(
            !s.upsert_edge(&p, &h, &e, EdgeKind::Contains, &json!({}))
                .unwrap(),
            "duplicate edge"
        );
        assert!(s
            .upsert_edge(&p, &e, &o, EdgeKind::LinksTo, &json!({}))
            .unwrap());
        let only_in = s
            .surface_graph(
                &p,
                &GraphFilter {
                    authz: vec![NodeAuthz::InScope],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(only_in.nodes.len(), 2);
        assert_eq!(
            only_in.edges.len(),
            1,
            "edges to filtered-out nodes are dropped"
        );
        let d = s.node_detail(&e).unwrap();
        assert_eq!((d.incoming.len(), d.outgoing.len()), (1, 1));
        let limited = s
            .surface_graph(
                &p,
                &GraphFilter {
                    limit: 1,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(limited.truncated && limited.total_nodes == 3);
    }

    #[test]
    fn sessions_round_trip_and_orphans_fail() {
        let (s, p) = setup();
        let req = DiscoveryRequest {
            project_id: p.clone(),
            seeds: vec![],
            max_pages: 10,
            max_depth: 2,
            seed_policy_targets: true,
        };
        assert!(
            s.create_session(&req, "no-such-version").is_err(),
            "sessions must reference a real policy version"
        );
        let policy = hound_types::policy::CompiledPolicy {
            schema: 1,
            include: vec![],
            exclude: vec![],
            prohibited: vec![],
            max_rps: None,
            required_headers: vec![],
            rule_ids: vec![],
        };
        s.activate_policy(&p, "v1", &policy, false).unwrap();
        let sess = s.create_session(&req, "v1").unwrap();
        assert_eq!(sess.state, SessionState::Running);
        let stats = DiscoveryStats {
            fetched: 3,
            ..Default::default()
        };
        s.update_session(&sess.id, SessionState::Running, &stats, None)
            .unwrap();
        assert_eq!(s.get_session(&sess.id).unwrap().stats.fetched, 3);
        assert_eq!(s.fail_orphaned_sessions().unwrap(), 1);
        let after = s.get_session(&sess.id).unwrap();
        assert_eq!(after.state, SessionState::Failed);
        assert!(after.ended_at.is_some());
    }
}
