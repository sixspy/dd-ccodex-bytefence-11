"""切口 11 / SMP-PAD-LIE-11 验收测试。

当班口径：甲路径（LANE=A）——填充谎称就地拒跳，游标不出合法边界，
正式记录零增；三账（游标台账 / 拒收 / 隔离草稿）齐落；并发风暴全员拒跳。
"""

import json
import struct
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from backend.bytefence.codec.frame import TAG_NESTED, TAG_PAD, pack_tlv
from backend.bytefence.codec.pad_lie import (
    LANE,
    OUTCOME_REFUSED,
    OUTCOME_SAFE,
    OUTCOME_TRUNCATED,
    PAD_LIE_REASON,
    block_pad_lie,
    build_pad_lie_frame,
    canonical_pad_fixed_hex,
    canonical_pad_lie_hex,
    inspect_pad_cursor,
    run_pad_lie_storm,
)
from backend.bytefence.db import session as db_session

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
PAD_PATH = "/api/fence/codec/pad-lie/block"
STORM_PATH = "/api/fence/pad-lie/storm"


# ---------------------------------------------------------------------------
# 纯游标守卫：几何硬不变量
# ---------------------------------------------------------------------------

def test_canonical_sample_matches_fixture_catalog():
    samples = json.loads((FIXTURES / "samples.json").read_text(encoding="utf-8"))
    by_code = {s["sample_code"]: s for s in samples}
    assert by_code["SMP-PAD-LIE-11"]["hex_preview"] == canonical_pad_lie_hex()
    assert by_code["SMP-PAD-FIX-11"]["hex_preview"] == canonical_pad_fixed_hex()
    draft = json.loads((FIXTURES / "isolated_drafts.json").read_text(encoding="utf-8"))
    assert any(d["reason"] == PAD_LIE_REASON and d["session_code"] == "DEC-2508A" for d in draft)


def test_canonical_lie_geometry_never_leaves_bounds():
    raw = build_pad_lie_frame()
    verdict = inspect_pad_cursor(raw)
    assert verdict["outcome"] == OUTCOME_REFUSED
    assert verdict["reason"] == PAD_LIE_REASON
    jump = verdict["jump"]
    cursor = verdict["cursor"]
    # 核心物理不变量：守卫后游标绝不越过帧尾。
    assert cursor["cursor_after_guard"] <= len(raw)
    assert cursor["cursor_never_exceeded"] is True
    assert jump["allowed"] is False
    assert jump["applied_delta"] == 0
    assert jump["requested_delta"] == 0x0200
    assert jump["target_offset"] == cursor["cursor_after_header"] + 0x0200
    assert jump["target_offset"] > len(raw)
    assert jump["overflow_by"] == jump["target_offset"] - len(raw)
    assert verdict["pad"]["declared_len"] == 512
    # 后继载荷记录绝不可能被守卫收集（守卫只做游标体检，不产出 records）。
    assert "records" not in verdict


def test_corrected_frame_is_safe_and_decodes():
    raw = build_pad_lie_frame(truthful_pad=True, record_id="REC-PADLIE11-FIXED")
    verdict = inspect_pad_cursor(raw)
    assert verdict["outcome"] == OUTCOME_SAFE
    assert verdict["jump"]["allowed"] is True
    from backend.bytefence.codec.frame import decode_container

    parsed = decode_container(raw)
    assert not hasattr(parsed, "reason") or parsed.__class__.__name__ == "DecodeOk"
    assert [r["record_id"] for r in parsed.records] == ["REC-PADLIE11-FIXED"]


@pytest.mark.parametrize("declared", [1, 6, 7, 8, 32, 255, 256, 4095, 4096, 4097, 0xFFFF, 0xFFFFFFFF])
@pytest.mark.parametrize("real_len", [0, 1, 8, 64])
def test_fuzz_pad_lie_variants_cursor_always_bounded(declared, real_len):
    trailing = b"\x00" * 12 + pack_tlv(0x0001, b'{"record_id":"X"}')
    raw = b"BF02" + bytes([1]) + struct.pack(">HI", TAG_PAD, declared) + b"\x00" * real_len + trailing
    verdict = inspect_pad_cursor(raw)
    cursor_after = verdict["cursor"]["cursor_after_guard"]
    assert cursor_after is not None and cursor_after <= len(raw)
    if verdict["outcome"] == OUTCOME_REFUSED:
        j = verdict["jump"]
        assert j["allowed"] is False and j["applied_delta"] == 0
        assert j["target_offset"] > len(raw) and j["overflow_by"] > 0
        assert verdict["cursor"]["cursor_after_guard"] == 11


def test_pad_lie_inside_nested_container_is_caught():
    inner_lie = struct.pack(">HI", TAG_PAD, 0x1000) + b"\x00" * 4
    outer = b"BF02" + bytes([1]) + pack_tlv(TAG_NESTED, inner_lie)
    verdict = inspect_pad_cursor(outer)
    assert verdict["outcome"] == OUTCOME_REFUSED
    assert "nested@" in verdict["path"]
    assert verdict["cursor"]["cursor_after_guard"] <= len(outer)


def test_truncated_header_is_structured_not_crash():
    verdict = inspect_pad_cursor(bytes.fromhex("424630320100"))
    assert verdict["outcome"] == OUTCOME_TRUNCATED
    assert verdict["cursor"]["cursor_after_guard"] <= 6


# ---------------------------------------------------------------------------
# HTTP 三面验收：游标面 / 正式记录册 / 进度展示数据
# ---------------------------------------------------------------------------

def _official_count(client, headers, session="DEC-2508A"):
    rows = client.get(f"/api/fence/records?session_code={session}", headers=headers).json()
    return len(rows), {r["record_id"] for r in rows}


def test_block_endpoint_path_a_three_surfaces(authed):
    client, headers = authed
    before_n, before_ids = _official_count(client, headers)
    assert "REC-SEED-01" in before_ids  # 正式册基线已知

    resp = client.post(PAD_PATH, headers=headers, json={
        "session_code": "DEC-2508A",
        "hex_body": canonical_pad_lie_hex(),
        "sample_code": "SMP-PAD-LIE-11",
    })
    assert resp.status_code == 200, resp.text
    data = resp.json()

    # 写入结局单选：甲路径
    assert data["pending"] is False
    assert data["lane"] == LANE == "A"
    assert data["outcome"] == OUTCOME_REFUSED
    assert data["refused"] is True
    assert data["wrote"] is False
    assert data["official_added"] == 0
    assert data["official_before"] == before_n
    assert data["official_after"] == before_n
    assert data["official_delta"] == 0
    assert data["jump_allowed"] is False
    assert data["jump"]["target_offset"] > data["frame_len"]
    assert data["cursor"]["cursor_after_guard"] <= data["frame_len"]
    assert data["event_id"] and data["draft_id"] and data["reject_id"]

    # 正式记录册：零增，后继伪记录绝不在册
    after_n, after_ids = _official_count(client, headers)
    assert after_n == before_n
    assert after_ids == before_ids
    assert "REC-PADLIE11-NEXT" not in after_ids

    # 游标台账面：事件可查且几何落库
    events = client.get("/api/fence/pad-lie/events?session_code=DEC-2508A&limit=10",
                        headers=headers).json()
    assert any(e["event_uid"] == data["event_uid"] and e["verdict"] == OUTCOME_REFUSED
               and e["jump_allowed"] is False and e["overflow_by"] > 0 for e in events)
    stats = client.get("/api/fence/pad-lie/stats", headers=headers).json()
    assert stats["lane"] == "A" and stats["refused"] >= 2  # 种子基线 + 本次

    # 隔离草稿台：留痕带专属原因与中文标签
    drafts = client.get("/api/fence/isolated?session_code=DEC-2508A", headers=headers).json()
    assert any(d["reason"] == PAD_LIE_REASON and d["id"] == data["draft_id"]
               and d["reason_label"] for d in drafts)

    # 拒收计数（正式册摘要面）同步
    summary = client.get("/api/fence/sessions/DEC-2508A/summary", headers=headers).json()
    assert summary["official_count"] == before_n
    assert summary["isolated_count"] >= 2  # 种子 pad 草稿 + 本次


def test_block_endpoint_accepts_body_encoding_and_sample_lookup(authed):
    client, headers = authed
    import base64

    b64 = base64.b64encode(build_pad_lie_frame()).decode()
    resp = client.post(PAD_PATH, headers=headers, json={
        "session_code": "DEC-2508A", "body": b64, "encoding": "base64",
    })
    assert resp.status_code == 200, resp.text
    assert resp.json()["outcome"] == OUTCOME_REFUSED

    resp2 = client.post(PAD_PATH, headers=headers, json={
        "session_code": "DEC-2508A", "sample_code": "SMP-PAD-LIE-11",
    })
    assert resp2.status_code == 200
    assert resp2.json()["outcome"] == OUTCOME_REFUSED
    assert resp2.json()["sample_code"] == "SMP-PAD-LIE-11"


def test_block_endpoint_errors_and_auth(authed):
    client, headers = authed
    assert client.post(PAD_PATH, json={"session_code": "DEC-2508A",
                                       "hex_body": "zzzz"}).status_code == 401
    bad_hex = client.post(PAD_PATH, headers=headers,
                          json={"session_code": "DEC-2508A", "hex_body": "zz"})
    assert bad_hex.status_code == 400
    odd_hex = client.post(PAD_PATH, headers=headers,
                           json={"session_code": "DEC-2508A", "hex_body": "abc"})
    assert odd_hex.status_code == 400
    missing = client.post(PAD_PATH, headers=headers,
                          json={"session_code": "NO-SUCH-SESSION",
                                "hex_body": canonical_pad_lie_hex()})
    assert missing.status_code == 404
    trunc = client.post(PAD_PATH, headers=headers,
                         json={"session_code": "DEC-2508A", "hex_body": "424630320100"})
    assert trunc.status_code == 200
    assert trunc.json()["outcome"] == OUTCOME_TRUNCATED
    assert trunc.json()["wrote"] is False


def test_preview_surface_reports_pad_cursor_honestly(authed):
    client, headers = authed
    resp = client.post("/api/fence/decode/preview", headers=headers, json={
        "session_code": "DEC-2508A",
        "body": canonical_pad_lie_hex(),
        "encoding": "hex",
    })
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["ok"] is False
    assert data["reason"] == PAD_LIE_REASON
    assert data["pad_cursor"]["jump"]["allowed"] is False
    assert data["pad_cursor"]["cursor"]["cursor_after_guard"] <= data["raw_len"]


def test_ingest_desk_path_hard_rejects_and_clears_poison_buffer(authed):
    client, headers = authed
    before_n, before_ids = _official_count(client, headers)
    stream_id = "pad-lie-ingest-11"
    resp = client.post("/api/fence/ingest/chunk", headers=headers, json={
        "session_code": "DEC-2508A",
        "stream_id": stream_id,
        "body": canonical_pad_lie_hex(),
        "encoding": "hex",
    })
    assert resp.status_code == 200, resp.text
    result = resp.json()
    assert result["frames_ok"] == 0
    assert result["pad_lie_blocked"] is True
    assert result["buffer_len"] == 0  # 毒缓冲不得留存伪装“等待推进”
    assert any(r["reason"] == PAD_LIE_REASON for r in result["rejects"])

    after_n, after_ids = _official_count(client, headers)
    assert after_n == before_n and after_ids == before_ids
    buffers = client.get("/api/fence/buffers?session_code=DEC-2508A", headers=headers).json()
    assert not any(b["stream_id"] == stream_id for b in buffers)

    drafts = client.get("/api/fence/isolated?session_code=DEC-2508A", headers=headers).json()
    assert any(d["reason"] == PAD_LIE_REASON and d["session_code"] == "DEC-2508A"
               and d["hex_preview"] for d in drafts)


def test_corrected_sample_continues_through_oneshot_without_miss(authed):
    client, headers = authed
    before_n, _ = _official_count(client, headers)
    resp = client.post("/api/fence/ingest/oneshot", headers=headers, json={
        "session_code": "DEC-2508A",
        "body": canonical_pad_fixed_hex(),
        "encoding": "hex",
    })
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["ok"] is True
    assert data["records"][0]["record_id"] == "REC-PADLIE11-FIXED"
    after_n, after_ids = _official_count(client, headers)
    assert after_n == before_n + 1
    assert "REC-PADLIE11-FIXED" in after_ids
    # 纠正后再投谎言，正式册依然零增
    lie = client.post(PAD_PATH, headers=headers, json={
        "session_code": "DEC-2508A", "hex_body": canonical_pad_lie_hex()}).json()
    assert lie["outcome"] == OUTCOME_REFUSED and lie["official_delta"] == 0
    final_n, final_ids = _official_count(client, headers)
    assert final_n == after_n and "REC-PADLIE11-NEXT" not in final_ids


# ---------------------------------------------------------------------------
# 争用与风暴
# ---------------------------------------------------------------------------

def test_storm_endpoint_all_refused_within_memory(authed):
    client, headers = authed
    before_n = len(client.get("/api/fence/records?session_code=DEC-2508A",
                              headers=headers).json())
    resp = client.post(STORM_PATH, headers=headers, json={
        "session_code": "DEC-2508A", "total": 64, "concurrency": 16,
    })
    assert resp.status_code == 200, resp.text
    storm = resp.json()
    assert storm["lane"] == "A"
    assert storm["total"] == 64
    assert storm["refused"] == 64
    assert storm["errors"] == 0
    assert storm["jumps_succeeded"] == 0
    assert storm["cursor_breaches"] == 0
    assert storm["all_refused"] is True
    assert storm["contention_safe"] is True
    assert storm["official_delta"] == 0
    assert storm["official_after"] == before_n
    assert storm["rss_ok"] is True and storm["memory_within_line"] is True

    after_n = len(client.get("/api/fence/records?session_code=DEC-2508A",
                            headers=headers).json())
    assert after_n == before_n


def test_concurrent_service_calls_no_double_jump(client):
    """直接以多线程打开独立连接调用服务：两路（及 N 路）并发谎称都必须拒跳。"""
    from backend.bytefence.db import db_path

    assert db_path().exists()  # client fixture 已把 BYTEFENCE_DB 指到 tmp 并完成播种
    n_workers = 24
    barrier = threading.Barrier(n_workers)
    results: list[dict] = []
    lock = threading.Lock()

    def worker(_i):
        barrier.wait()
        try:
            with db_session() as conn:
                res = block_pad_lie(
                    conn, "DEC-2508A", canonical_pad_lie_hex(),
                    operator="并发争用测试",
                )
            with lock:
                results.append(res)
        except Exception as exc:  # noqa: BLE001
            with lock:
                results.append({"error": repr(exc)})

    with ThreadPoolExecutor(max_workers=n_workers) as pool:
        list(pool.map(worker, range(n_workers)))

    assert len(results) == n_workers
    assert not any("error" in r for r in results), results
    assert all(r["outcome"] == OUTCOME_REFUSED for r in results)
    assert all(r["jump_allowed"] is False for r in results)
    assert all(r["official_delta"] == 0 for r in results)
    with db_session() as conn:
        official = conn.execute(
            "SELECT COUNT(*) c FROM official_records WHERE session_code='DEC-2508A'"
        ).fetchone()["c"]
        events = conn.execute(
            "SELECT COUNT(*) c FROM pad_lie_events WHERE verdict=?", (OUTCOME_REFUSED,)
        ).fetchone()["c"]
    # 基线 1 条种子正式记录（本测试不经过 HTTP 纠正流程）。
    assert official == 1
    # 每个并发请求都留下一条台账（+1 条种子事件），无漏记。
    assert events >= n_workers + 1


def test_frontend_serves_pad_guard_console(client):
    page = client.get("/")
    assert page.status_code == 200
    shell = client.get("/js/shell.js")
    assert shell.status_code == 200 and "pad_lie_guard.js" in shell.text
    guard = client.get("/js/pad_lie_guard.js")
    assert guard.status_code == 200
    assert "PadLieGuard" in guard.text
    assert "SMP-PAD-LIE-11" in guard.text or canonical_pad_lie_hex() in guard.text
    css = client.get("/css/fence.css")
    assert css.status_code == 200 and "pad-ruler" in css.text
