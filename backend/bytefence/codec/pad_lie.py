"""切口 11：对齐填充谎称禁跳游标。

当班口径（选定后不改口）：**甲路径 · 就地拒跳（LANE = "A"）**。

契约（复现条件 SMP-PAD-LIE-11）：

1. ``0x0007`` 对齐填充的声明长度把游标带出 BF02 帧合法边界时，守卫在**推进之前**
   判定；谎称落点 ``claimed_end`` 只作为观测几何记录，绝不用于移动游标。
2. 硬不变量：报告的 ``cursor_after`` 永远 ``<= len(data)``；
   ``jump.allowed is False``、``jump.applied_delta == 0``。
3. 该帧整体拒解，填充之后的后继 TLV 一律不再解析，``official_records`` 零增。
4. 每次判定落三张账：``pad_lie_events``（填充游标面台账，含完整几何）、
   ``ingest_rejects``（拒收计数）、``isolated_drafts``（隔离草稿留痕）。
5. 并发/风暴下每个请求使用独立 SQLite 连接与纯函数判定，无共享游标、无共享
   可变缓冲；两路并发谎称不可能“都跳转成功”。

乙路径（隔离草稿 + 纠正闸门状态机）本刀不采用，避免写入结局口径混用；
纠正后的合法样本仍走既有 ``/decode/preview`` + ``/ingest/oneshot`` 标准链路
完成“纠正后继续解码”。
"""

from __future__ import annotations

import json
import os
import struct
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from backend.bytefence.clock import now_text
from backend.bytefence.codec.frame import (
    HEADER_LEN,
    MAGIC,
    TAG_NESTED,
    TAG_PAD,
    TAG_PAYLOAD,
    body_from_text,
    pack_tlv,
)
from backend.bytefence.db import one, session as db_session
from backend.bytefence.lookup import Missing, require_session

CUT_NO = 11
TITLE = "对齐填充谎称禁跳游标"
PATH = "/api/fence/codec/pad-lie/block"

#: 当班选定路径：甲 = 就地拒跳。API/UI/台账均带此标记，不得与乙口径混用。
LANE = "A"
LANE_LABEL = "甲路径·就地拒跳（游标不出界 · 正式册零增）"

#: 填充谎称越界的统一拒收原因（vocab 中有中文标签）。
PAD_LIE_REASON = "对齐填充长度谎称越界"

#: 台账结局词汇（可观测写入结局必须单选）。
OUTCOME_REFUSED = "REFUSED_IN_PLACE"  # 甲路径：谎称命中，就地拒跳
OUTCOME_SAFE = "SAFE_NO_LIE"          # 有填充但长度诚实，游标全程在界内
OUTCOME_BAD_FRAME = "REJECTED_FRAME"  # 魔数/头长/TLV 数量等基础结构不合法
OUTCOME_TRUNCATED = "TRUNCATED_HEADER"  # TLV 头本身截断，无法确认填充长度

#: 对齐填充的合理量级上限（字节）。超过它即使字节给足也标记 absurd 风险，
#: 但“是否拒跳”的硬判据仍是声明落点是否越过帧尾。
MAX_PAD_DECLARED = 4096

#: 风暴规模护栏，防止演练端点自身被滥用放大。
STORM_MAX_TOTAL = 512
STORM_MAX_CONCURRENCY = 64

#: SMP-PAD-LIE-11 标准攻击样本（紧凑形态，hex <= 240 字符，可进样本目录预览列）。
#: 结构：BF02 v1 + 0x0007 填充（谎称 0x0200=512，实给 8 个零字节）+
#: 后继 0x0001 载荷（REC-PADLIE11-NEXT，越界后绝不可入册）。
CANONICAL_LIE_RECORD_ID = "REC-PADLIE11-NEXT"
CANONICAL_FIXED_RECORD_ID = "REC-PADLIE11-FIXED"


def build_pad_lie_frame(
    *,
    declared: int = 0x0200,
    real_pad: bytes = b"\x00" * 8,
    record_id: str = CANONICAL_LIE_RECORD_ID,
    title: str = "后继乱序标签",
    body: str = "填充越界后不得被解析入册",
    truthful_pad: bool = False,
) -> bytes:
    """构造切口 11 标准样本。``truthful_pad=True`` 时把填充长度改成实给长度
    （即“纠正版”），用于证明纠正后标准链路可正常解码入册。"""
    pad_len = len(real_pad) if truthful_pad else declared
    successor_json = json.dumps(
        {"record_id": record_id, "title": title, "body": body},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return (
        MAGIC
        + bytes([1])
        + struct.pack(">HI", TAG_PAD, pad_len)
        + real_pad
        + pack_tlv(TAG_PAYLOAD, successor_json)
    )


def canonical_pad_lie_hex() -> str:
    return build_pad_lie_frame().hex()


def canonical_pad_fixed_hex() -> str:
    return build_pad_lie_frame(truthful_pad=True, record_id=CANONICAL_FIXED_RECORD_ID,
                               title="纠正后对齐填充", body="填充长度已如实纠正").hex()


# ---------------------------------------------------------------------------
# 运行期水位与并发仪表（进程内、线程安全；只做计数，不持有任何样本/游标状态）
# ---------------------------------------------------------------------------

_GAUGE_LOCK = threading.Lock()
_GAUGE: dict[str, int] = {
    "calls": 0,
    "in_flight": 0,
    "refused": 0,
    "safe": 0,
    "bad_frame": 0,
    "truncated": 0,
    "errors": 0,
}


def gauge_snapshot() -> dict[str, int]:
    with _GAUGE_LOCK:
        return dict(_GAUGE)


def process_rss_kb() -> dict[str, Any]:
    """读取本进程当前常驻内存（VmRSS）与峰值（ru_maxrss，Linux 单位 KB）。"""
    rss_kb: float | None = None
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                rss_kb = float(line.split()[1])
                break
    except OSError:
        rss_kb = None
    peak_kb: float | None = None
    try:
        import resource

        peak_kb = float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    except (OSError, ValueError):
        peak_kb = None
    limit_kb = int(os.environ.get("BYTEFENCE_RSS_LIMIT_KB", str(512 * 1024)))
    current = rss_kb if rss_kb is not None else peak_kb or 0.0
    return {
        "rss_kb": round(current, 1),
        "peak_rss_kb": round(peak_kb or current, 1),
        "rss_limit_kb": limit_kb,
        "rss_ok": current <= limit_kb,
    }


# ---------------------------------------------------------------------------
# 纯函数游标守卫：不碰数据库、不碰网络、不持有跨调用状态
# ---------------------------------------------------------------------------

def _scan_pad_cursors(
    data: bytes,
    pos: int,
    *,
    path: str,
    depth: int,
    max_depth: int,
    max_tlv: int,
    observations: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """在 ``data`` 上以帧绝对偏移严格有界地走 TLV。

    返回 ``None`` 表示未发现填充谎称；否则返回一个拦截几何 dict。
    关键纪律：只有当 ``declared <= 帧内剩余字节`` 时才允许 ``pos`` 前进
    ``declared``；谎称长度**绝不**参与游标推进。
    """
    n = len(data)
    scanned = 0
    while pos < n:
        if scanned >= max_tlv:
            return {"kind": "tlv_limit", "at_offset": pos, "path": path,
                    "scanned_before_block": scanned}
        if pos + 6 > n:
            # tag+len 六字节头都不完整：无法确认填充长度，属截断而非越界跳。
            return {"kind": "truncated_header", "at_offset": pos, "path": path,
                    "scanned_before_block": scanned}
        tag, declared = struct.unpack(">HI", data[pos : pos + 6])
        tag_offset = pos
        value_start = pos + 6
        scanned += 1

        if tag == TAG_PAD:
            available = n - value_start
            claimed_end = value_start + declared
            pad_obs = {
                "path": path,
                "tag": tag,
                "tag_offset": tag_offset,
                "value_start": value_start,
                "declared_len": declared,
                "present_bytes": max(0, available),
                "claimed_end": claimed_end,
                "legal_limit": n,
                "overflow_by": max(0, claimed_end - n),
                "absurd": declared > MAX_PAD_DECLARED,
                "lie": declared > available,
            }
            observations.append(pad_obs)
            if declared > available:
                # —— 悬崖时刻：游标停在值区入口，拒绝按谎言跳跃 ——
                return {"kind": "pad_lie", **pad_obs,
                        "scanned_before_block": scanned}

        # 长度在合法界内才消费值区，游标推进永远不越过帧尾。
        if declared > n - value_start:
            # 理论上上面的 pad 分支已拦；非 pad 标签的越界交由主解析器口径，
            # 守卫扫描到此停止，避免任何越界推进。
            return {"kind": "length_oob_other_tag", "tag": tag, "at_offset": tag_offset,
                    "value_start": value_start, "declared_len": declared,
                    "claimed_end": value_start + declared, "legal_limit": n,
                    "overflow_by": value_start + declared - n, "path": path,
                    "scanned_before_block": scanned}

        value_end = value_start + declared
        if tag == TAG_NESTED and depth + 1 <= max_depth:
            inner = data[value_start:value_end]
            inner_hit = _scan_pad_cursors(
                inner,
                0,
                path=f"{path}->nested@{tag_offset}",
                depth=depth + 1,
                max_depth=max_depth,
                max_tlv=max_tlv,
                observations=observations,
            )
            if inner_hit is not None:
                return inner_hit
        pos = value_end

    return None


def inspect_pad_cursor(data: bytes, *, max_depth: int = 12, max_tlv: int = 256) -> dict[str, Any]:
    """对任意字节做填充游标体检，返回可直接观测/落账的裁决 dict。

    响应中的 ``cursor.cursor_after_guard`` 是本函数给出的守卫后游标，
    对任何输入都满足 ``<= len(data)``（由有界扫描结构保证）。
    """
    frame_len = len(data or b"")
    if frame_len < HEADER_LEN:
        return {
            "outcome": OUTCOME_BAD_FRAME,
            "reason": f"数据过短：不足 BF02 头 {HEADER_LEN} 字节（实际 {frame_len}）",
            "frame_len": frame_len,
            "version": None,
            "observations": [],
            "pad": None,
            "cursor": {
                "frame_len": frame_len,
                "legal_boundary": frame_len,
                "cursor_after_guard": frame_len,
                "cursor_never_exceeded": True,
            },
            "jump": {"allowed": False, "applied_delta": 0, "requested_delta": 0,
                     "target_offset": frame_len, "legal_limit": frame_len, "overflow_by": 0},
        }
    if data[:4] != MAGIC:
        return {
            "outcome": OUTCOME_BAD_FRAME,
            "reason": "魔数不是 BF02",
            "frame_len": frame_len,
            "version": data[4],
            "observations": [],
            "pad": None,
            "cursor": {
                "frame_len": frame_len,
                "legal_boundary": frame_len,
                "cursor_after_guard": min(4, frame_len),
                "cursor_never_exceeded": True,
            },
            "jump": {"allowed": False, "applied_delta": 0, "requested_delta": 0,
                     "target_offset": 4, "legal_limit": frame_len, "overflow_by": 0},
        }

    version = data[4]
    observations: list[dict[str, Any]] = []
    hit = _scan_pad_cursors(
        data,
        HEADER_LEN,
        path="root",
        depth=0,
        max_depth=max_depth,
        max_tlv=max_tlv,
        observations=observations,
    )

    if hit is None:
        return {
            "outcome": OUTCOME_SAFE,
            "reason": "对齐填充长度诚实，游标全程在合法边界内",
            "frame_len": frame_len,
            "version": version,
            "observations": observations,
            "pad": observations[-1] if observations else None,
            "cursor": {
                "frame_len": frame_len,
                "legal_boundary": frame_len,
                "cursor_after_guard": frame_len,
                "cursor_never_exceeded": True,
                "pad_count": len(observations),
            },
            "jump": {"allowed": True, "applied_delta": 0, "requested_delta": 0,
                     "target_offset": frame_len, "legal_limit": frame_len, "overflow_by": 0},
        }

    kind = hit.get("kind")
    if kind == "pad_lie":
        tag_offset = int(hit["tag_offset"])
        value_start = int(hit["value_start"])
        declared = int(hit["declared_len"])
        claimed_end = int(hit["claimed_end"])
        overflow = int(hit["overflow_by"])
        return {
            "outcome": OUTCOME_REFUSED,
            "reason": PAD_LIE_REASON,
            "detail": (
                f"0x0007 对齐填充声明 {declared} 字节，值区实际仅剩 "
                f"{hit['present_bytes']} 字节；谎称落点 {claimed_end} 超出帧尾 "
                f"{frame_len} 共 {overflow} 字节。守卫在推进前拒跳，游标冻结于 "
                f"{value_start}（值区入口），后继标签不予解析。"
            ),
            "frame_len": frame_len,
            "version": version,
            "path": hit.get("path", "root"),
            "scanned_before_block": hit.get("scanned_before_block", 0),
            "observations": observations,
            "pad": {k: v for k, v in hit.items() if k not in ("kind",)},
            "cursor": {
                "frame_len": frame_len,
                "legal_boundary": frame_len,
                "pad_tag_offset": tag_offset,
                "cursor_after_header": value_start,
                "cursor_after_guard": value_start,
                "cursor_never_exceeded": value_start <= frame_len,
            },
            "jump": {
                "allowed": False,
                "requested_delta": declared,
                "applied_delta": 0,
                "target_offset": claimed_end,
                "legal_limit": frame_len,
                "overflow_by": overflow,
                "within_bounds": False,
            },
        }

    if kind == "truncated_header":
        at = int(hit["at_offset"])
        return {
            "outcome": OUTCOME_TRUNCATED,
            "reason": "TLV 标签/长度头截断，无法确认填充声明长度",
            "frame_len": frame_len,
            "version": version,
            "path": hit.get("path", "root"),
            "observations": observations,
            "pad": None,
            "cursor": {
                "frame_len": frame_len,
                "legal_boundary": frame_len,
                "truncated_at": at,
                "cursor_after_guard": min(at, frame_len),
                "cursor_never_exceeded": True,
            },
            "jump": {"allowed": False, "applied_delta": 0, "requested_delta": 0,
                     "target_offset": min(at + 6, frame_len), "legal_limit": frame_len,
                     "overflow_by": 0},
        }

    # tlv_limit / length_oob_other_tag：基础结构拒绝，同样不发生越界跳。
    at = int(hit.get("at_offset", frame_len))
    return {
        "outcome": OUTCOME_BAD_FRAME,
        "reason": "TLV 数量超限或存在非填充标签长度越界",
        "frame_len": frame_len,
        "version": version,
        "path": hit.get("path", "root"),
        "observations": observations,
        "pad": None,
        "cursor": {
            "frame_len": frame_len,
            "legal_boundary": frame_len,
            "at_offset": at,
            "cursor_after_guard": min(at, frame_len),
            "cursor_never_exceeded": min(at, frame_len) <= frame_len,
        },
        "jump": {
            "allowed": False,
            "applied_delta": 0,
            "requested_delta": int(hit.get("declared_len", 0) or 0),
            "target_offset": int(hit.get("claimed_end", at)),
            "legal_limit": frame_len,
            "overflow_by": int(hit.get("overflow_by", 0) or 0),
        },
    }


# ---------------------------------------------------------------------------
# 台账查询与统计
# ---------------------------------------------------------------------------

def _event_row_to_dict(row) -> dict[str, Any]:
    item = dict(row)
    try:
        item["detail"] = json.loads(item.pop("detail_json") or "{}")
    except json.JSONDecodeError:
        item["detail"] = {}
    item["jump_allowed"] = bool(item.get("jump_allowed"))
    return item


def list_pad_events(conn, session_code: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit or 50), 200))
    if session_code:
        rows = conn.execute(
            """
            SELECT id, event_uid, session_code, operator, sample_code, verdict, reason,
                   frame_len, pad_tag_offset, value_start, declared_len, claimed_end,
                   legal_limit, overflow_by, cursor_after, jump_allowed,
                   official_before, official_after, draft_id, reject_id,
                   detail_json, created_at
            FROM pad_lie_events WHERE session_code = ?
            ORDER BY id DESC LIMIT ?
            """,
            (session_code, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT id, event_uid, session_code, operator, sample_code, verdict, reason,
                   frame_len, pad_tag_offset, value_start, declared_len, claimed_end,
                   legal_limit, overflow_by, cursor_after, jump_allowed,
                   official_before, official_after, draft_id, reject_id,
                   detail_json, created_at
            FROM pad_lie_events ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [_event_row_to_dict(r) for r in rows]


def pad_guard_stats(conn) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT verdict, COUNT(*) AS c FROM pad_lie_events GROUP BY verdict"
    ).fetchall()
    by_verdict = {r["verdict"]: int(r["c"] or 0) for r in rows}
    official_total = int(
        conn.execute("SELECT COUNT(*) AS c FROM official_records").fetchone()["c"] or 0
    )
    return {
        "lane": LANE,
        "lane_label": LANE_LABEL,
        "total_events": sum(by_verdict.values()),
        "refused": by_verdict.get(OUTCOME_REFUSED, 0),
        "safe": by_verdict.get(OUTCOME_SAFE, 0),
        "truncated": by_verdict.get(OUTCOME_TRUNCATED, 0),
        "bad_frame": by_verdict.get(OUTCOME_BAD_FRAME, 0),
        "by_verdict": by_verdict,
        "official_total": official_total,
        "gauge": gauge_snapshot(),
        "rss": process_rss_kb(),
    }


def _official_count(conn, session_code: str) -> int:
    return int(
        one(
            conn,
            "SELECT COUNT(*) AS c FROM official_records WHERE session_code = ?",
            (session_code,),
        )["c"]
        or 0
    )


def _resolve_raw(
    conn,
    *,
    hex_body: str,
    body_text: str,
    encoding: str,
    sample_code: str,
) -> tuple[bytes, str]:
    """按 sample_code > body > hex_body 的优先级解析投喂字节。"""
    if sample_code:
        row = one(conn, "SELECT hex_preview FROM sample_catalog WHERE sample_code = ?", (sample_code,))
        if row is None:
            raise Missing(f"样本 {sample_code} 不存在")
        return body_from_text(row["hex_preview"] or "", "hex"), sample_code
    text = body_text or hex_body or ""
    if not str(text).strip():
        return b"", ""
    return body_from_text(text, encoding or "hex"), sample_code or ""


# ---------------------------------------------------------------------------
# 切口 11 主服务：单次拦截 + 三账落库
# ---------------------------------------------------------------------------

def block_pad_lie(
    conn,
    session_code: str,
    hex_body: str = "",
    *,
    operator: str = "",
    body_text: str = "",
    encoding: str = "hex",
    sample_code: str = "",
) -> dict[str, Any]:
    require_session(conn, session_code)
    with _GAUGE_LOCK:
        _GAUGE["calls"] += 1
        _GAUGE["in_flight"] += 1
    started = time.perf_counter()
    event_uid = uuid.uuid4().hex
    try:
        raw, resolved_sample = _resolve_raw(
            conn,
            hex_body=hex_body,
            body_text=body_text,
            encoding=encoding,
            sample_code=sample_code,
        )
        verdict = inspect_pad_cursor(raw)
        outcome = verdict["outcome"]
        refused = outcome == OUTCOME_REFUSED
        now = now_text()

        official_before = _official_count(conn, session_code)
        reject_id: int | None = None
        draft_id: int | None = None

        if refused:
            conn.execute(
                """
                INSERT INTO ingest_rejects (session_code, stream_id, reason, rejected_at, byte_len)
                VALUES (?, 'pad-lie-guard', ?, ?, ?)
                """,
                (session_code, PAD_LIE_REASON, now, len(raw)),
            )
            reject_id = int(conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"])
            conn.execute(
                """
                INSERT INTO isolated_drafts (session_code, reason, hex_preview, isolated_at, byte_len)
                VALUES (?, ?, ?, ?, ?)
                """,
                (session_code, PAD_LIE_REASON, raw[:120].hex(), now, len(raw)),
            )
            draft_id = int(conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"])

        official_after = _official_count(conn, session_code)

        pad = verdict.get("pad") or {}
        cursor = verdict.get("cursor") or {}
        jump = verdict.get("jump") or {}
        detail_json = json.dumps(verdict, ensure_ascii=False, separators=(",", ":"))
        conn.execute(
            """
            INSERT INTO pad_lie_events (
              event_uid, session_code, operator, sample_code, verdict, reason,
              frame_len, pad_tag_offset, value_start, declared_len, claimed_end,
              legal_limit, overflow_by, cursor_after, jump_allowed,
              official_before, official_after, draft_id, reject_id, detail_json, created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                event_uid,
                session_code,
                operator or "",
                resolved_sample or "",
                outcome,
                verdict.get("reason", ""),
                int(verdict.get("frame_len", len(raw))),
                pad.get("tag_offset"),
                pad.get("value_start"),
                pad.get("declared_len"),
                pad.get("claimed_end"),
                jump.get("legal_limit", verdict.get("frame_len", len(raw))),
                jump.get("overflow_by", 0),
                cursor.get("cursor_after_guard"),
                1 if jump.get("allowed") else 0,
                official_before,
                official_after,
                draft_id,
                reject_id,
                detail_json,
                now,
            ),
        )
        event_id = int(conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"])

        with _GAUGE_LOCK:
            if refused:
                _GAUGE["refused"] += 1
            elif outcome == OUTCOME_SAFE:
                _GAUGE["safe"] += 1
            elif outcome == OUTCOME_TRUNCATED:
                _GAUGE["truncated"] += 1
            else:
                _GAUGE["bad_frame"] += 1

        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        if refused:
            detail = verdict.get("detail") or PAD_LIE_REASON
        elif outcome == OUTCOME_SAFE:
            detail = "填充长度诚实，游标全程在界内，未触发拒跳"
        else:
            detail = verdict.get("reason", "样本未通过填充游标体检")

        return {
            "pending": False,
            "cut": CUT_NO,
            "title": TITLE,
            "lane": LANE,
            "lane_label": LANE_LABEL,
            "outcome": outcome,
            "verdict": verdict,
            "blocked": refused or outcome in (OUTCOME_BAD_FRAME, OUTCOME_TRUNCATED),
            "refused": refused,
            "jump_allowed": bool(jump.get("allowed")),
            "wrote": False,
            "official_added": 0,
            "official_before": official_before,
            "official_after": official_after,
            "official_delta": official_after - official_before,
            "event_id": event_id,
            "event_uid": event_uid,
            "reject_id": reject_id,
            "draft_id": draft_id,
            "session_code": session_code,
            "operator": operator or "",
            "sample_code": resolved_sample or "",
            "frame_len": len(raw),
            "cursor": cursor,
            "jump": jump,
            "detail": detail,
            "elapsed_ms": elapsed_ms,
            "ts": now,
            "rss": process_rss_kb(),
        }
    except Exception:
        with _GAUGE_LOCK:
            _GAUGE["errors"] += 1
        raise
    finally:
        with _GAUGE_LOCK:
            _GAUGE["in_flight"] = max(0, _GAUGE["in_flight"] - 1)


# ---------------------------------------------------------------------------
# 并发风暴演练（服务端扇出；每个 worker 独立 DB 连接）
# ---------------------------------------------------------------------------

def _storm_payload(hex_body: str, sample_code: str) -> bytes:
    if hex_body and hex_body.strip():
        return body_from_text(hex_body, "hex")
    # 默认（或请求未提供正文）使用 SMP-PAD-LIE-11 标准攻击帧。
    return build_pad_lie_frame()


def run_pad_lie_storm(
    session_code: str,
    *,
    total: int = 64,
    concurrency: int = 16,
    hex_body: str = "",
    operator: str = "",
    sample_code: str = "SMP-PAD-LIE-11",
) -> dict[str, Any]:
    total = max(1, min(int(total or 64), STORM_MAX_TOTAL))
    concurrency = max(1, min(int(concurrency or 16), STORM_MAX_CONCURRENCY))

    with db_session() as conn:
        require_session(conn, session_code)
        official_before = _official_count(conn, session_code)

    raw = _storm_payload(hex_body, sample_code)
    rss_before = process_rss_kb()
    started = time.perf_counter()
    outcomes: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    errors = 0

    def worker(_idx: int) -> dict[str, Any]:
        try:
            with db_session() as conn:
                return block_pad_lie(
                    conn,
                    session_code,
                    "",
                    operator=operator or "pad-storm",
                    body_text=raw.hex(),
                    encoding="hex",
                )
        except Exception as exc:  # 风暴中任何单请求异常都要被计数而不是炸掉整轮
            return {"error": f"{type(exc).__name__}: {exc}", "outcome": "WORKER_ERROR"}

    with ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="pad-lie-storm") as pool:
        for res in pool.map(worker, range(total)):
            results.append(res)
            outcome = str(res.get("outcome", "UNKNOWN"))
            outcomes[outcome] = outcomes.get(outcome, 0) + 1
            if "error" in res:
                errors += 1

    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    rss_after = process_rss_kb()
    with db_session() as conn:
        official_after = _official_count(conn, session_code)

    refused = outcomes.get(OUTCOME_REFUSED, 0)
    # 争用失败现象的直接度量：声称命中却 jump.allowed=True 的次数必须为 0。
    jumps_succeeded = sum(
        1 for r in results if r.get("outcome") == OUTCOME_REFUSED and r.get("jump_allowed") is True
    )
    cursor_breaches = sum(
        1
        for r in results
        if isinstance(r.get("cursor"), dict)
        and r["cursor"].get("cursor_after_guard") is not None
        and int(r["cursor"]["cursor_after_guard"]) > int(r.get("frame_len", 0))
    )
    rss_growth_kb = round(rss_after["rss_kb"] - rss_before["rss_kb"], 1)
    return {
        "cut": CUT_NO,
        "lane": LANE,
        "lane_label": LANE_LABEL,
        "session_code": session_code,
        "total": total,
        "concurrency": concurrency,
        "payload_len": len(raw),
        "refused": refused,
        "outcomes": outcomes,
        "errors": errors,
        "jumps_succeeded": jumps_succeeded,
        "cursor_breaches": cursor_breaches,
        "all_refused": refused == total and errors == 0,
        "contention_safe": jumps_succeeded == 0 and cursor_breaches == 0 and errors == 0,
        "official_before": official_before,
        "official_after": official_after,
        "official_delta": official_after - official_before,
        "elapsed_ms": elapsed_ms,
        "throughput_rps": round(total / max(elapsed_ms / 1000.0, 1e-6), 1),
        "rss_before_kb": rss_before["rss_kb"],
        "rss_after_kb": rss_after["rss_kb"],
        "rss_growth_kb": rss_growth_kb,
        "rss_limit_kb": rss_after["rss_limit_kb"],
        "rss_ok": rss_after["rss_ok"],
        "memory_within_line": rss_after["rss_ok"],
        "detail": (
            f"风暴 {total} 路 / 并发 {concurrency}：全员拒跳 {refused}，"
            f"越界跳转成功 {jumps_succeeded}，游标出界 {cursor_breaches}，"
            f"异常 {errors}；正式册 {official_before}→{official_after}。"
        ),
    }
