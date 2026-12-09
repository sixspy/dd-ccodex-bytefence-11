"""SQLite 连接与表结构。库路径由环境变量 BYTEFENCE_DB 指定。"""

import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

#: 同一进程内按库路径串行化事务，彻底消除高并发风暴下的
#: ``database is locked``（判定逻辑本身无共享状态，串行化只保护 SQLite 写）。
_PATH_LOCKS: dict[str, threading.RLock] = {}
_PATH_LOCKS_GUARD = threading.Lock()


def _path_lock(path: Path) -> threading.RLock:
    key = str(path.resolve())
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PATH_LOCKS[key] = lock
        return lock


def busy_timeout_ms() -> int:
    return int(os.environ.get("BYTEFENCE_SQLITE_BUSY_TIMEOUT_MS", "30000"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  display_name TEXT NOT NULL,
  role_name TEXT NOT NULL,
  bench_lane TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  username TEXT NOT NULL REFERENCES users(username),
  issued_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sample_catalog (
  id INTEGER PRIMARY KEY,
  sample_code TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  kind TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  hex_preview TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS decode_sessions (
  id INTEGER PRIMARY KEY,
  session_code TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL,
  operator_name TEXT NOT NULL,
  opened_at TEXT NOT NULL,
  closed_at TEXT,
  status TEXT NOT NULL DEFAULT 'open'
);

CREATE TABLE IF NOT EXISTS ingest_buffer (
  session_code TEXT NOT NULL,
  stream_id TEXT NOT NULL,
  raw_bytes BLOB NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (session_code, stream_id)
);

CREATE TABLE IF NOT EXISTS official_records (
  id INTEGER PRIMARY KEY,
  session_code TEXT NOT NULL REFERENCES decode_sessions(session_code),
  record_id TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  decoded_at TEXT NOT NULL,
  container_version INTEGER NOT NULL,
  official INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS isolated_drafts (
  id INTEGER PRIMARY KEY,
  session_code TEXT NOT NULL,
  reason TEXT NOT NULL,
  hex_preview TEXT NOT NULL,
  isolated_at TEXT NOT NULL,
  byte_len INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ingest_rejects (
  id INTEGER PRIMARY KEY,
  session_code TEXT NOT NULL,
  stream_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  rejected_at TEXT NOT NULL,
  byte_len INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_stability_log (
  id INTEGER PRIMARY KEY,
  captured_at TEXT NOT NULL,
  decode_heap_kb REAL NOT NULL,
  peak_heap_kb REAL NOT NULL,
  samples_decoded INTEGER NOT NULL,
  rejects_count INTEGER NOT NULL,
  budget_green INTEGER NOT NULL DEFAULT 0,
  ttfb_ms REAL NOT NULL,
  notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS pad_lie_events (
  id INTEGER PRIMARY KEY,
  event_uid TEXT NOT NULL UNIQUE,
  session_code TEXT NOT NULL,
  operator TEXT NOT NULL DEFAULT '',
  sample_code TEXT NOT NULL DEFAULT '',
  verdict TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  frame_len INTEGER NOT NULL DEFAULT 0,
  pad_tag_offset INTEGER,
  value_start INTEGER,
  declared_len INTEGER,
  claimed_end INTEGER,
  legal_limit INTEGER,
  overflow_by INTEGER NOT NULL DEFAULT 0,
  cursor_after INTEGER,
  jump_allowed INTEGER NOT NULL DEFAULT 0,
  official_before INTEGER NOT NULL DEFAULT 0,
  official_after INTEGER NOT NULL DEFAULT 0,
  draft_id INTEGER,
  reject_id INTEGER,
  detail_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_records_session ON official_records (session_code, decoded_at);
CREATE INDEX IF NOT EXISTS idx_drafts_session ON isolated_drafts (session_code, isolated_at);
CREATE INDEX IF NOT EXISTS idx_reject_session ON ingest_rejects (session_code, rejected_at);
CREATE INDEX IF NOT EXISTS idx_decode_open ON decode_sessions (status, opened_at);
CREATE INDEX IF NOT EXISTS idx_pad_events_session ON pad_lie_events (session_code, id);
CREATE INDEX IF NOT EXISTS idx_pad_events_verdict ON pad_lie_events (verdict, id);
"""


def db_path() -> Path:
    raw = os.environ.get("BYTEFENCE_DB")
    if raw:
        return Path(raw)
    return ROOT / "data" / "bytefence.sqlite"


def connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=max(1.0, busy_timeout_ms() / 1000.0))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    # 跨进程（如测试进程 + 服务进程）争用时让写锁等待，而非立刻 database is locked。
    conn.execute(f"PRAGMA busy_timeout = {busy_timeout_ms()}")
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)


def one(conn: sqlite3.Connection, sql: str, params: tuple = ()):
    return conn.execute(sql, params).fetchone()


def all_rows(conn: sqlite3.Connection, sql: str, params: tuple = ()):
    return conn.execute(sql, params).fetchall()


def as_bool(value) -> bool:
    return bool(value)


def num(value, places: int = 2):
    if value is None:
        return None
    return round(float(value), places)


@contextmanager
def session():
    lock = _path_lock(db_path())
    conn = connect()
    try:
        # 锁覆盖“业务写 + 提交”整段事务：同进程内事务串行，杜绝写锁互踩。
        with lock:
            yield conn
            conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()