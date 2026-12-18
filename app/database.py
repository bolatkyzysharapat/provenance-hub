import json
import sqlite3
from pathlib import Path
from app.patterns.creational import ProvenanceCertificate


def get_connection(db_path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(Path(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
    cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def init_db(db_path: Path | str) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS certificates (
                cert_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                author_name TEXT NOT NULL,
                asset_type TEXT NOT NULL,
                license_type TEXT NOT NULL,
                original_filename TEXT NOT NULL,
                protected_filename TEXT NOT NULL,
                original_sha256 TEXT NOT NULL,
                protected_sha256 TEXT NOT NULL,
                watermark_payload TEXT NOT NULL,
                created_at TEXT NOT NULL,
                derived_from TEXT DEFAULT '',
                conflict_flag INTEGER DEFAULT 0,
                history_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        _ensure_column(conn, "certificates", "derived_from", "TEXT DEFAULT ''")
        _ensure_column(conn, "certificates", "conflict_flag", "INTEGER DEFAULT 0")
        conn.commit()


def save_certificate(db_path: Path | str, cert: ProvenanceCertificate) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO certificates (
                cert_id, title, author_name, asset_type, license_type,
                original_filename, protected_filename, original_sha256,
                protected_sha256, watermark_payload, created_at,
                derived_from, conflict_flag, history_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                cert.cert_id,
                cert.title,
                cert.author_name,
                cert.asset_type,
                cert.license_type,
                cert.original_filename,
                cert.protected_filename,
                cert.original_sha256,
                cert.protected_sha256,
                cert.watermark_payload,
                cert.created_at,
                cert.derived_from,
                1 if cert.conflict_flag else 0,
                json.dumps(cert.history),
            ),
        )
        conn.commit()


def log_event(db_path: Path | str, event_type: str, details: str) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            "INSERT INTO audit_events (event_type, details) VALUES (?, ?)",
            (event_type, details),
        )
        conn.commit()


def _row_to_certificate(row: sqlite3.Row) -> ProvenanceCertificate:
    keys = set(row.keys())
    return ProvenanceCertificate(
        cert_id=row["cert_id"],
        title=row["title"],
        author_name=row["author_name"],
        asset_type=row["asset_type"],
        license_type=row["license_type"],
        original_filename=row["original_filename"],
        protected_filename=row["protected_filename"],
        original_sha256=row["original_sha256"],
        protected_sha256=row["protected_sha256"],
        watermark_payload=row["watermark_payload"],
        created_at=row["created_at"],
        derived_from=row["derived_from"] if "derived_from" in keys and row["derived_from"] else "",
        conflict_flag=bool(row["conflict_flag"]) if "conflict_flag" in keys else False,
        history=json.loads(row["history_json"] or "[]"),
    )


def list_certificates(db_path: Path | str) -> list[ProvenanceCertificate]:
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM certificates ORDER BY rowid DESC").fetchall()
    return [_row_to_certificate(r) for r in rows]


def get_certificate(db_path: Path | str, cert_id: str) -> ProvenanceCertificate | None:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM certificates WHERE cert_id = ?", (cert_id,)).fetchone()
    return _row_to_certificate(row) if row else None


def list_recent_events(db_path: Path | str, limit: int = 12) -> list[dict]:
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT event_type, details, created_at FROM audit_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_certificate_files(db_path: Path | str, cert_id: str) -> dict | None:
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            """
            SELECT cert_id, title, original_filename, protected_filename
            FROM certificates
            WHERE cert_id = ?
            """,
            (cert_id,),
        ).fetchone()
        if not row:
            return None
        return dict(row)
    finally:
        conn.close()


def delete_certificate_record(db_path: Path | str, cert_id: str) -> bool:
    conn = get_connection(db_path)
    try:
        cursor = conn.execute("DELETE FROM certificates WHERE cert_id = ?", (cert_id,))
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()