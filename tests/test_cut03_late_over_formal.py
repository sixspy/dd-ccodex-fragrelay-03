"""fragrelay-03: 晚到残片碰不得已经确认的正文 (乙路径 / 残片冷库隔离).

Reproduction: fill and confirm one burst in a session, then feed a late
fragment for that same session. The confirmed body bytes are captured before
the late arrival and compared after. The three faces that must agree from the
same database are:

* confirmed body bytes (and its checksum) frozen,
* formal overwrite count zero-increase,
* cold-store presence (the late fragment is quarantined exactly once).
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading

import pytest

from backend.fragrelay import db
from backend.fragrelay.burst import fragment
from backend.fragrelay.burst.cuts import cut03_late_over_formal
from backend.fragrelay.coldfrag import store as cold_store
from backend.fragrelay.relay import promoter


def _packet(session_key, seq_no, total, text, gateway="GW-NORTH-01", version="mesh-burst-v3"):
    raw = text.encode("utf-8")
    return {
        "session_key": session_key,
        "seq_no": seq_no,
        "total": total,
        "payload_b64": base64.b64encode(raw).decode(),
        "checksum_hex": hashlib.sha256(str(seq_no).encode() + raw).hexdigest(),
        "gateway_code": gateway,
        "version_tag": version,
    }


def _confirm(session_key="MSG-CONFIRM-1", chunks=("甲段。", "乙段。", "丙段。")):
    for idx, chunk in enumerate(chunks):
        fragment.burst_feed_from_json(_packet(session_key, idx, len(chunks), chunk))
    formal = promoter.get_formal_by_uid(session_key)
    assert formal is not None, "前置：会话应已升册"
    return formal


def test_late_fragment_does_not_touch_confirmed_body(fresh_db):
    formal = _confirm()
    before = {
        "body_text": formal["body_text"],
        "body_bytes": formal["body_bytes"],
        "checksum_hex": formal["checksum_hex"],
        "overwrite_count": formal["overwrite_count"],
    }
    assert before["body_text"] == "甲段。乙段。丙段。"

    # 迟到残片：同 seq 不同正文，撞已确认报文
    late = fragment.burst_feed_from_json(_packet("MSG-CONFIRM-1", 0, 3, "篡改！"))
    assert late["status"] == "late_quarantined"
    assert late["fragment_id"] is None
    assert late["promoted"] is None

    after = promoter.get_formal_by_uid("MSG-CONFIRM-1")
    # 面一：正文与校验和停住
    assert after["body_text"] == before["body_text"]
    assert after["body_bytes"] == before["body_bytes"]
    assert after["checksum_hex"] == before["checksum_hex"]
    # 面二：覆盖次数零增
    assert after["overwrite_count"] == before["overwrite_count"] == 0
    # 面三：冷库入账恰好一次
    cold = [c for c in cold_store.list_cold() if c["session_key"] == "MSG-CONFIRM-1"]
    assert len(cold) == 1
    assert cold[0]["quarantine_key"] == late["quarantine_key"]
    assert cold[0]["reason"] == cold_store.LATE_QUARANTINE_REASON

    # 预览面：不把晚到片画成对正文的合法修订
    preview = fragment.export_session_fragments("MSG-CONFIRM-1")
    assert preview["preview"]["text"] == before["body_text"]
    assert preview["preview"]["source"] == "formal_snapshot"
    assert preview["preview"]["overwrite_count"] == 0
    assert [r["seq_no"] for r in preview["late_residuals"]] == [0]
    # ingress 原片未被晚到片改写
    ingress = {f["seq_no"]: f["payload_b64"] for f in preview["fragments"]}
    assert ingress[0] == _packet("MSG-CONFIRM-1", 0, 3, "甲段。")["payload_b64"]


def test_late_fragment_after_adjudication_keeps_body_frozen(fresh_db):
    formal = _confirm("MSG-CONFIRM-2")
    before_text = formal["body_text"]
    before_bytes = formal["body_bytes"]

    late = fragment.burst_feed_from_json(_packet("MSG-CONFIRM-2", 1, 3, "替换二！"))
    assert late["status"] == "late_quarantined"
    key = late["quarantine_key"]

    result = cut03_late_over_formal.adjudicate(key, "rejected")
    assert result["status"] == "adjudicated"
    assert result["outcome"] == "rejected"

    after = promoter.get_formal_by_uid("MSG-CONFIRM-2")
    assert after["body_text"] == before_text
    assert after["body_bytes"] == before_bytes
    assert after["overwrite_count"] == 0

    report = cut03_late_over_formal.report("MSG-CONFIRM-2")
    assert report["formal"]["body_bytes"] == before_bytes
    assert report["formal"]["overwrite_count"] == 0
    assert report["late_cold_count"] == 1
    assert report["adjudicated_count"] == 1
    # 再裁定一次不得重复入账
    again = cut03_late_over_formal.adjudicate(key, "rejected")
    assert again["status"] == "already_adjudicated"
    assert len([c for c in cold_store.list_cold() if c["session_key"] == "MSG-CONFIRM-2"]) == 1


def test_repeated_identical_late_fragment_counts_once(fresh_db):
    _confirm("MSG-CONFIRM-3")
    pkt = _packet("MSG-CONFIRM-3", 2, 3, "重复晚到！")
    r1 = fragment.burst_feed_from_json(pkt)
    r2 = fragment.burst_feed_from_json(pkt)
    assert r1["status"] == "late_quarantined"
    assert r2["status"] == "late_already_quarantined"
    cold = [c for c in cold_store.list_cold() if c["session_key"] == "MSG-CONFIRM-3"]
    assert len(cold) == 1
    assert promoter.get_formal_by_uid("MSG-CONFIRM-3")["overwrite_count"] == 0


def test_open_session_still_accepts_fragments(fresh_db):
    """非已确认会话照常走主链路：晚到守卫不得误伤正常拼包。"""
    for idx in range(2):
        res = fragment.burst_feed_from_json(_packet("MSG-OPEN-1", idx, 3, f"片{idx}"))
        assert res["status"] == "accepted"
    assert promoter.get_formal_by_uid("MSG-OPEN-1") is None
    cold = [c for c in cold_store.list_cold() if c["session_key"] == "MSG-OPEN-1"]
    assert cold == []


def test_cut03_endpoint_reports_and_adjudicates(fresh_db):
    client = _client()
    token = _login(client)
    headers = {"Authorization": f"Bearer {token}"}

    _confirm("MSG-CONFIRM-4")
    late = fragment.burst_feed_from_json(_packet("MSG-CONFIRM-4", 0, 3, "端点晚到！"))
    key = late["quarantine_key"]

    rep = client.get("/api/late/report/MSG-CONFIRM-4", headers=headers).json()
    assert rep["late_cold_count"] == 1
    assert rep["formal"]["overwrite_count"] == 0

    adj = client.post(
        "/api/cuts/cut03",
        json={"action": "adjudicate", "quarantine_key": key, "outcome": "rejected"},
        headers=headers,
    ).json()
    assert adj["status"] == "adjudicated"

    chain = client.post(
        "/api/cuts/cut03",
        json={"action": "chain", "session_key": "MSG-CONFIRM-4"},
        headers=headers,
    )
    assert chain.status_code == 200
    assert chain.json()["status"] == "guarded"
    assert chain.json()["report"]["late_cold_count"] == 1


def test_contention_two_distinct_late_fragments(fresh_db):
    """争用：两块不同晚到残片同时顶同一条已确认报文，不得两边都改写成功。

    乙路径下不会有任何一边改写正文；两块都被隔离，正文与覆盖次数不变。
    """
    formal = _confirm("MSG-CONFIRM-5")
    before_text = formal["body_text"]
    before_overwrite = formal["overwrite_count"]
    before_bytes = formal["body_bytes"]

    packets = [
        _packet("MSG-CONFIRM-5", 0, 3, "争用甲！"),
        _packet("MSG-CONFIRM-5", 0, 3, "争用乙！"),
    ]
    results: dict[int, dict] = {}

    def worker(i):
        try:
            results[i] = fragment.burst_feed_from_json(packets[i])
        except Exception as exc:  # pragma: no cover - recorded for assertion
            results[i] = {"status": "exception", "detail": str(exc)}

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert all(r["status"].startswith("late_") for r in results.values())
    after = promoter.get_formal_by_uid("MSG-CONFIRM-5")
    assert after["body_text"] == before_text
    assert after["body_bytes"] == before_bytes
    assert after["overwrite_count"] == before_overwrite == 0
    cold = [c for c in cold_store.list_cold() if c["session_key"] == "MSG-CONFIRM-5"]
    # 两块不同字节 -> 两条独立隔离账，正文零改写
    assert len(cold) == 2
    assert len({c["quarantine_key"] for c in cold}) == 2


def test_late_stress_zero_failures(fresh_db):
    """第二轴：晚到冲击压测零失败且进程不崩。"""
    total_rounds = 40
    for i in range(total_rounds):
        key = f"MSG-STRESS-{i}"
        formal = _confirm(key, chunks=("一", "二", "三"))
        before = promoter.get_formal_by_uid(key)
        # 每轮三片晚到，字节各不相同
        for seq, text in ((0, f"改0-{i}"), (1, f"改1-{i}"), (2, f"改2-{i}")):
            res = fragment.burst_feed_from_json(_packet(key, seq, 3, text))
            assert res["status"] in ("late_quarantined", "late_already_quarantined")
        after = promoter.get_formal_by_uid(key)
        assert after["body_text"] == before["body_text"]
        assert after["overwrite_count"] == before["overwrite_count"] == 0
        cold = [c for c in cold_store.list_cold() if c["session_key"] == key]
        assert len(cold) == 3

    report = cut03_late_over_formal.report("MSG-STRESS-39")
    assert report["found"] is True
    assert report["late_cold_count"] == 3
    assert report["formal"]["overwrite_count"] == 0


# --- helpers reusing the FastAPI test pattern from tests/test_api.py ---------

def _client():
    from fastapi.testclient import TestClient

    from backend.fragrelay.app import app

    return TestClient(app)


def _login(client) -> str:
    res = client.post("/api/auth/login", json={"username": "mesh01", "password": "mesh01"})
    assert res.status_code == 200
    return res.json()["token"]
