"""样本字节缓冲、解码预览与正式记录写入。"""

import os

from backend.bytefence.clock import now_text
from backend.bytefence.codec.frame import decode_container, decode_stream
from backend.bytefence.db import one
from backend.bytefence.lookup import normalize_stream_id, require_session

#: 单路流半包缓冲的内存预算（KB，可由环境变量覆盖）。填充谎称用超大声明长度
#: 诱导“继续等字节”时，缓冲不得无限增长把进程内存水位拽出界。
MAX_STREAM_BUFFER_BYTES = int(os.environ.get("BYTEFENCE_MAX_STREAM_BUFFER_KB", "4096")) * 1024


def _load_buffer(conn, session_code: str, stream_id: str) -> bytes:
    row = one(
        conn,
        "SELECT raw_bytes FROM ingest_buffer WHERE session_code = ? AND stream_id = ?",
        (session_code, stream_id),
    )
    if row is None:
        return b""
    return bytes(row["raw_bytes"])


def _save_buffer(conn, session_code: str, stream_id: str, data: bytes) -> None:
    conn.execute(
        """
        INSERT INTO ingest_buffer (session_code, stream_id, raw_bytes, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(session_code, stream_id) DO UPDATE SET
          raw_bytes = excluded.raw_bytes,
          updated_at = excluded.updated_at
        """,
        (session_code, stream_id, data, now_text()),
    )


def _log_reject(conn, session_code: str, stream_id: str, reason: str, byte_len: int) -> None:
    conn.execute(
        """
        INSERT INTO ingest_rejects (session_code, stream_id, reason, rejected_at, byte_len)
        VALUES (?, ?, ?, ?, ?)
        """,
        (session_code, stream_id, reason, now_text(), byte_len),
    )


def _isolate(conn, session_code: str, reason: str, raw: bytes) -> int:
    preview = raw[:120].hex()
    conn.execute(
        """
        INSERT INTO isolated_drafts (session_code, reason, hex_preview, isolated_at, byte_len)
        VALUES (?, ?, ?, ?, ?)
        """,
        (session_code, reason, preview, now_text(), len(raw)),
    )
    return conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]


def _write_records(conn, session_code: str, parsed, stream_id: str) -> list[int]:
    ids: list[int] = []
    for rec in parsed.records:
        conn.execute(
            """
            INSERT INTO official_records (
              session_code, record_id, title, body, payload_json, decoded_at, container_version, official
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                session_code,
                str(rec.get("record_id", f"auto-{stream_id}")),
                str(rec.get("title", "未命名记录")),
                str(rec.get("body", "")),
                __import__("json").dumps(rec, ensure_ascii=False),
                now_text(),
                parsed.version,
            ),
        )
        ids.append(conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"])
    return ids


def append_chunk(conn, session_code: str, stream_id: str, chunk: bytes) -> dict:
    require_session(conn, session_code)
    stream_id = normalize_stream_id(stream_id)
    merged = _load_buffer(conn, session_code, stream_id) + chunk

    # 内存预算护栏：超过单流上限的累积（典型：填充长度吹牛 + 持续投喂）
    # 直接硬拒并清空毒缓冲，绝不把越界等待伪装成正常进度。
    if len(merged) > MAX_STREAM_BUFFER_BYTES:
        reason = "流式缓冲超预算"
        _log_reject(conn, session_code, stream_id, reason, len(merged))
        isolate_ids = [_isolate(conn, session_code, reason, merged)]
        _save_buffer(conn, session_code, stream_id, b"")
        return {
            "session_code": session_code,
            "stream_id": stream_id,
            "appended": len(chunk),
            "buffer_len": 0,
            "frames_ok": 0,
            "rejects": [{"reason": reason, "byte_len": len(merged)}],
            "official_ids": [],
            "isolated_ids": isolate_ids,
            "complete": False,
            "buffer_overflow": True,
            "buffer_limit_bytes": MAX_STREAM_BUFFER_BYTES,
        }

    oks, rejects, tail = decode_stream(merged)
    official_ids: list[int] = []
    isolate_ids: list[int] = []
    from backend.bytefence.codec.frame import PARTIAL_REASONS

    pad_lie_blocked = False
    for reject in rejects:
        if reject.reason in PARTIAL_REASONS:
            continue
        if reject.reason == "对齐填充长度谎称越界":
            pad_lie_blocked = True
        _log_reject(conn, session_code, stream_id, reject.reason, reject.byte_len)
        if reject.reason not in ("帧前噪声",):
            isolate_ids.append(_isolate(conn, session_code, reject.reason, chunk))
    for ok in oks:
        official_ids.extend(_write_records(conn, session_code, ok, stream_id))
    _save_buffer(conn, session_code, stream_id, tail)
    return {
        "session_code": session_code,
        "stream_id": stream_id,
        "appended": len(chunk),
        "buffer_len": len(tail),
        "frames_ok": len(oks),
        "rejects": [{"reason": r.reason, "byte_len": r.byte_len} for r in rejects],
        "official_ids": official_ids,
        "isolated_ids": isolate_ids,
        "pad_lie_blocked": pad_lie_blocked,
        "complete": len(tail) == 0 and len(oks) > 0 and not rejects,
    }


def preview_bytes(conn, session_code: str, raw: bytes) -> dict:
    require_session(conn, session_code)
    from backend.bytefence.codec.frame import preview_tree

    return preview_tree(raw)


def one_shot_ingest(conn, session_code: str, raw: bytes) -> dict:
    from backend.bytefence.codec.frame import DecodeReject

    require_session(conn, session_code)
    parsed = decode_container(raw)
    if isinstance(parsed, DecodeReject):
        _log_reject(conn, session_code, "oneshot", parsed.reason, parsed.byte_len)
        draft_id = _isolate(conn, session_code, parsed.reason, raw)
        return {
            "ok": False,
            "reason": parsed.reason,
            "isolated_id": draft_id,
            "official_ids": [],
        }
    ids = _write_records(conn, session_code, parsed, "oneshot")
    return {"ok": True, "official_ids": ids, "records": parsed.records, "version": parsed.version}


def buffer_state(conn, session_code: str | None = None) -> list[dict]:
    if session_code:
        rows = conn.execute(
            """
            SELECT session_code, stream_id, length(raw_bytes) AS buf_len, updated_at
            FROM ingest_buffer WHERE session_code = ? AND length(raw_bytes) > 0
            ORDER BY updated_at DESC
            """,
            (session_code,),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT session_code, stream_id, length(raw_bytes) AS buf_len, updated_at
            FROM ingest_buffer WHERE length(raw_bytes) > 0
            ORDER BY updated_at DESC LIMIT 200
            """
        ).fetchall()
    return [dict(r) for r in rows]