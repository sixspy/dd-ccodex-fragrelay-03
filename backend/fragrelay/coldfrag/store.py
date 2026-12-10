"""Cold storage for late or stale mesh fragments."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from typing import Any

from backend.fragrelay import db

LATE_QUARANTINE_REASON = "晚到残片·撞已确认正式报文"


def _expiry(ttl_hours: int) -> str:
    return (datetime.utcnow() + timedelta(hours=ttl_hours)).isoformat()


def insert_residual(
    conn: sqlite3.Connection,
    session_key: str,
    seq_no: int,
    payload_b64: str,
    gateway_code: str,
    reason: str,
    ttl_hours: int = 72,
    *,
    quarantine_key: str | None = None,
    source_session_id: int | None = None,
) -> dict[str, Any]:
    """Insert one residual row using an open caller transaction.

    The caller owns the commit so the cold row, the late-residual ledger and
    the frozen formal body always land together or not at all.
    """
    rid = db.execute(
        conn,
        """
        INSERT INTO cold_fragments(
            session_key, seq_no, payload_b64, reason, gateway_code, expires_at,
            quarantine_key, source_session_id
        ) VALUES (?,?,?,?,?,?,?,?)
        """,
        (session_key, seq_no, payload_b64, reason, gateway_code, _expiry(ttl_hours),
         quarantine_key, source_session_id),
    )
    row = db.fetch_one(conn, "SELECT * FROM cold_fragments WHERE id=?", (rid,))
    return db.row_to_dict(row) or {}


def store_residual(
    session_key: str,
    seq_no: int,
    payload_b64: str,
    gateway_code: str,
    reason: str,
    ttl_hours: int = 72,
) -> dict[str, Any]:
    with db.transaction() as conn:
        return insert_residual(
            conn, session_key, seq_no, payload_b64, gateway_code, reason, ttl_hours
        )


def quarantine_late_residual(
    conn: sqlite3.Connection,
    *,
    quarantine_key: str,
    session_key: str,
    message_uid: str,
    seq_no: int,
    payload_b64: str,
    checksum_hex: str,
    gateway_code: str,
    source_session_id: int | None,
    detail: dict[str, Any] | None = None,
    ttl_hours: int = 72,
) -> dict[str, Any]:
    """Write the cold row and its ledger entry for one rejected late fragment.

    Runs inside the caller's transaction. A repeated late fragment with the
    same quarantine key returns the existing row instead of counting twice.
    """
    existing = db.fetch_one(
        conn,
        "SELECT * FROM cold_fragments WHERE quarantine_key=?",
        (quarantine_key,),
    )
    if existing:
        return {"status": "already_quarantined", "cold": db.row_to_dict(existing)}

    cold = insert_residual(
        conn,
        session_key,
        seq_no,
        payload_b64,
        gateway_code,
        LATE_QUARANTINE_REASON,
        ttl_hours,
        quarantine_key=quarantine_key,
        source_session_id=source_session_id,
    )
    db.execute(
        conn,
        """
        INSERT INTO late_residual_ledger(
            quarantine_key, session_key, message_uid, seq_no, payload_b64,
            checksum_hex, gateway_code, outcome, detail_json
        ) VALUES (?,?,?,?,?,?,?,?,?)
        """,
        (
            quarantine_key,
            session_key,
            message_uid,
            seq_no,
            payload_b64,
            checksum_hex,
            gateway_code,
            "quarantined",
            json.dumps(detail or {}, ensure_ascii=False),
        ),
    )
    return {"status": "quarantined", "cold": cold}


def adjudicate_quarantine(quarantine_key: str, outcome: str) -> dict[str, Any] | None:
    """Mark a quarantined late fragment's disposition; the formal body never moves.

    The cold-row stamp, the ledger outcome and the journal event commit in one
    ``BEGIN IMMEDIATE`` transaction, so a half-adjudicated residual cannot be
    observed.
    """
    if outcome not in ("rejected", "retained"):
        raise ValueError("裁定结果非法")
    with db.transaction(immediate=True) as conn:
        cold = db.fetch_one(
            conn, "SELECT * FROM cold_fragments WHERE quarantine_key=?", (quarantine_key,)
        )
        ledger = db.fetch_one(
            conn, "SELECT * FROM late_residual_ledger WHERE quarantine_key=?", (quarantine_key,)
        )
        if not cold or not ledger:
            return None
        if cold["adjudicated_at"]:
            return {"status": "already_adjudicated", "cold": db.row_to_dict(cold)}
        db.execute(
            conn,
            "UPDATE cold_fragments SET adjudicated_at=datetime('now') WHERE quarantine_key=?",
            (quarantine_key,),
        )
        db.execute(
            conn,
            "UPDATE late_residual_ledger SET outcome=?, adjudicated_at=datetime('now') WHERE quarantine_key=?",
            (outcome, quarantine_key),
        )
        if cold["source_session_id"] is not None:
            db.journal_event(
                conn,
                int(cold["source_session_id"]),
                "late_residual_adjudicated",
                {"quarantine_key": quarantine_key, "outcome": outcome},
            )
        return {"status": "adjudicated", "outcome": outcome}


def list_cold(limit: int = 80) -> list[dict[str, Any]]:
    with db.transaction() as conn:
        rows = db.fetch_all(
            conn,
            """
            SELECT * FROM cold_fragments
            ORDER BY stored_at DESC, id DESC LIMIT ?
            """,
            (limit,),
        )
        return db.rows_to_dicts(rows)


def purge_expired() -> int:
    with db.transaction() as conn:
        cur = conn.execute("DELETE FROM cold_fragments WHERE expires_at IS NOT NULL AND expires_at < datetime('now')")
        return cur.rowcount


def cold_summary() -> dict[str, Any]:
    with db.transaction() as conn:
        total = db.fetch_one(conn, "SELECT COUNT(*) AS c FROM cold_fragments")
        reasons = db.fetch_all(
            conn,
            "SELECT reason, COUNT(*) AS c FROM cold_fragments GROUP BY reason ORDER BY c DESC",
        )
        quarantined = db.fetch_one(
            conn,
            "SELECT COUNT(*) AS c FROM cold_fragments WHERE quarantine_key IS NOT NULL",
        )
        return {
            "total": int(total["c"]) if total else 0,
            "by_reason": db.rows_to_dicts(reasons),
            "late_quarantined": int(quarantined["c"]) if quarantined else 0,
        }


def lookup_session_cold(session_key: str) -> list[dict[str, Any]]:
    with db.transaction() as conn:
        rows = db.fetch_all(
            conn,
            "SELECT * FROM cold_fragments WHERE session_key=? ORDER BY seq_no",
            (session_key,),
        )
        return db.rows_to_dicts(rows)
