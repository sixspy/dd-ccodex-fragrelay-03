"""Cut 03 — 晚到残片顶正式禁覆盖已确认.

Selected disposition (乙路径 / quarantine): a late residual that targets a
message already confirmed in the formal registry is never merged into the
formal body or its preview. It is written to the residual cold store exactly
once, with a ledger row in the same transaction, and the formal body stays
byte-for-byte frozen before and after adjudication. The alternative 甲路径
(reject the late fragment outright, no cold row) is deliberately NOT used;
both paths must never be mixed.

The mainline ingest path calls :func:`quarantine_late_residual` while holding
its ``BEGIN IMMEDIATE`` transaction. Because the read of the formal row, the
cold insert and the ledger insert share one writer transaction, the three
observable faces — confirmed body bytes, formal overwrite count, cold-store
presence — are always consistent with each other, including under contention
where two different late residuals hit the same confirmed message at once.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from backend.fragrelay import db
from backend.fragrelay.coldfrag import store as cold_store

CUT_ID = "cut03_late_over_formal"
POLICY = "quarantine_late_residual"
EVENT_QUARANTINED = "late_residual_quarantined"
EVENT_ADJUDICATED = "late_residual_adjudicated"


def quarantine_key(session_key: str, seq_no: int, checksum_hex: str) -> str:
    """Stable identity for one late residual.

    The checksum is part of the key so two late fragments that carry *different*
    bytes for the same (session, seq) become two distinct cold rows, instead of
    the unique index silently swallowing one of them.
    """
    return f"late::{session_key}::{int(seq_no)}::{checksum_hex.lower()}"


def _formal_snapshot(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "message_uid": row["message_uid"],
        "body_text": row["body_text"],
        "body_bytes": int(row["body_bytes"]),
        "checksum_hex": row["checksum_hex"],
        "overwrite_count": int(row["overwrite_count"]),
        "promoted_at": row["promoted_at"],
    }


def quarantine_late_residual(
    conn: sqlite3.Connection,
    *,
    session: sqlite3.Row,
    formal: sqlite3.Row,
    seq_no: int,
    payload_b64: str,
    checksum_hex: str,
    gateway_code: str,
) -> dict[str, Any]:
    """Quarantine one late residual inside the caller's transaction.

    Never updates ``formal_messages`` and never touches ``fragment_ingress``,
    ``completeness_bitmaps`` or ``reassembly_preview``; the confirmed body and
    its preview therefore stay at their pre-arrival bytes.
    """
    session_id = int(session["id"])
    session_key = str(session["session_key"])
    key = quarantine_key(session_key, seq_no, checksum_hex)
    written = cold_store.quarantine_late_residual(
        conn,
        quarantine_key=key,
        session_key=session_key,
        message_uid=str(formal["message_uid"]),
        seq_no=int(seq_no),
        payload_b64=payload_b64,
        checksum_hex=checksum_hex.lower(),
        gateway_code=gateway_code,
        source_session_id=session_id,
        detail={
            "cut": CUT_ID,
            "policy": POLICY,
            "formal_id": int(formal["id"]),
            "formal_checksum_hex": formal["checksum_hex"],
        },
    )
    db.journal_event(
        conn,
        session_id,
        EVENT_QUARANTINED,
        {
            "quarantine_key": key,
            "seq_no": int(seq_no),
            "formal_id": int(formal["id"]),
            "cold_status": written["status"],
        },
    )
    pre_bytes = int(formal["body_bytes"])
    return {
        "status": "late_quarantined" if written["status"] == "quarantined" else "late_already_quarantined",
        "cut": CUT_ID,
        "policy": POLICY,
        "session_id": session_id,
        "message_uid": formal["message_uid"],
        "quarantine_key": key,
        "cold": written["cold"],
        "formal": _formal_snapshot(formal),
        "preview": {
            "text": formal["body_text"],
            "bytes": pre_bytes,
            "expected_total": int(session["total_fragments"]),
            "is_complete": True,
            "source": "formal_snapshot",
        },
    }


def adjudicate(
    quarantine_key_value: str,
    outcome: str = "rejected",
) -> dict[str, Any] | None:
    """裁定: close out one quarantined late residual. The formal body never moves."""
    result = cold_store.adjudicate_quarantine(quarantine_key_value, outcome)
    if result is None:
        return None
    with db.transaction() as conn:
        ledger = db.fetch_one(
            conn,
            "SELECT * FROM late_residual_ledger WHERE quarantine_key=?",
            (quarantine_key_value,),
        )
    return {**result, "ledger": db.row_to_dict(ledger)}


def report(session_key: str) -> dict[str, Any]:
    """Same-source view of the three faces: body bytes, overwrite count, cold rows."""
    with db.transaction() as conn:
        sess = db.fetch_one(conn, "SELECT * FROM burst_sessions WHERE session_key=?", (session_key,))
        if not sess:
            return {"found": False}
        sid = int(sess["id"])
        formal = db.fetch_one(conn, "SELECT * FROM formal_messages WHERE session_id=?", (sid,))
        cold_rows = db.fetch_all(
            conn,
            "SELECT * FROM cold_fragments WHERE session_key=? AND quarantine_key IS NOT NULL ORDER BY id",
            (session_key,),
        )
        ledger_rows = db.fetch_all(
            conn,
            "SELECT * FROM late_residual_ledger WHERE session_key=? ORDER BY id",
            (session_key,),
        )
        return {
            "found": True,
            "session_state": sess["state"],
            "formal": _formal_snapshot(formal) if formal else None,
            "formal_body_bytes_live": len(formal["body_text"].encode("utf-8")) if formal else None,
            "late_cold_count": len(cold_rows),
            "late_ledger_count": len(ledger_rows),
            "quarantine_keys": [row["quarantine_key"] for row in cold_rows],
            "adjudicated_count": sum(1 for row in cold_rows if row["adjudicated_at"]),
        }


def handle(payload: dict[str, Any]) -> dict[str, Any]:
    """POST /api/cuts/cut03.

    * ``{"action": "adjudicate", "quarantine_key": ..., "outcome": ...}`` closes
      out a quarantined residual.
    * A payload carrying fragment fields runs through the guarded mainline
      ingest; a late hit on a confirmed message comes back ``late_quarantined``.
    * Anything else returns the guard policy plus a same-source report when a
      ``session_key`` is supplied.
    """
    action = str(payload.get("action") or "")
    if action == "adjudicate":
        key = payload.get("quarantine_key")
        if not key:
            return {"status": "error", "cut": CUT_ID, "detail": "缺少 quarantine_key"}
        result = adjudicate(str(key), str(payload.get("outcome") or "rejected"))
        if result is None:
            return {"status": "not_found", "cut": CUT_ID, "quarantine_key": key}
        return {"cut": CUT_ID, **result}

    if payload.get("session_key") and payload.get("payload_b64") and payload.get("checksum_hex"):
        from backend.fragrelay.burst import fragment

        body = dict(payload)
        body.pop("action", None)
        body.setdefault("total", payload.get("total", 0))
        try:
            result = fragment.burst_feed_from_json(body)
        except ValueError as exc:
            return {"status": "rejected_by_validation", "cut": CUT_ID, "detail": str(exc)}
        return {"cut": CUT_ID, **result}

    session_key = payload.get("session_key")
    return {
        "status": "guarded",
        "cut": CUT_ID,
        "policy": POLICY,
        "note": "晚到片撞已确认正文时入残片冷库隔离；正文与覆盖次数零增改写",
        "report": report(str(session_key)) if session_key else None,
    }
