"""
SQLite persistence layer for PhishGuard scan history and threat analytics.
Uses strictly parameterized SQL queries to eliminate injection risk.
"""

from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from analyzer import analyze_url

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "phishing_scans.db"

# Realistic baseline URLs scanned through the real engine on very first initialization.
INITIAL_SAMPLE_URLS = [
    "https://github.com/login",
    "https://www.google.com/search?q=phishing+awareness",
    "https://bit.ly/3xClaimBonus",
    "https://account-verify.online/reset",
    "https://paypa1-security-update.top/confirm",
    "http://192.168.1.45:8080/banking/login",
    "http://paypal.com.verify-account.xyz/signin",
    "https://cdn-docs.click/invoice_2026.pdf.exe",
]


def get_db_path() -> Path:
    env_path = os.environ.get("PHISHGUARD_DB")
    if env_path:
        return Path(env_path)
    # Vercel serverless filesystem is read-only except for /tmp.
    if os.environ.get("VERCEL"):
        return Path("/tmp") / "phishing_scans.db"
    return DEFAULT_DB_PATH


@contextmanager
def _connect(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    path = db_path or get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | None = None, seed_samples: bool = True) -> None:
    """Create tables and indexes; optionally seed initial demo scans once."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                normalized_url TEXT NOT NULL,
                domain TEXT NOT NULL,
                registered_domain TEXT NOT NULL DEFAULT '',
                scheme TEXT NOT NULL DEFAULT 'https',
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                threat_type TEXT NOT NULL,
                is_https INTEGER NOT NULL,
                findings_count INTEGER NOT NULL,
                findings_json TEXT NOT NULL,
                features_json TEXT NOT NULL,
                recommendations_json TEXT NOT NULL,
                positive_signals_json TEXT NOT NULL,
                anatomy_json TEXT NOT NULL,
                scanned_at TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans (scanned_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_risk_level ON scans (risk_level)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans (domain)")

        if seed_samples:
            row = conn.execute("SELECT value FROM meta WHERE key = 'seeded'").fetchone()
            if row is None:
                for sample_url in INITIAL_SAMPLE_URLS:
                    report = analyze_url(sample_url)
                    _insert_report(conn, report)
                conn.execute("INSERT INTO meta (key, value) VALUES ('seeded', '1')")


def _insert_report(conn: sqlite3.Connection, report: dict[str, Any]) -> dict[str, Any]:
    scanned_at = datetime.now(timezone.utc).isoformat()
    cursor = conn.execute(
        """
        INSERT INTO scans (
            url, normalized_url, domain, registered_domain, scheme,
            risk_score, risk_level, threat_type, is_https, findings_count,
            findings_json, features_json, recommendations_json,
            positive_signals_json, anatomy_json, scanned_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            report["url"],
            report["normalized_url"],
            report["domain"],
            report.get("registered_domain", ""),
            report.get("scheme", ""),
            int(report["risk_score"]),
            report["risk_level"],
            report["threat_type"],
            1 if report["is_https"] else 0,
            int(report["findings_count"]),
            json.dumps(report["findings"]),
            json.dumps(report["features"]),
            json.dumps(report["recommendations"]),
            json.dumps(report["positive_signals"]),
            json.dumps(report.get("anatomy", [])),
            scanned_at,
        ),
    )
    saved = dict(report)
    saved["id"] = cursor.lastrowid
    saved["scanned_at"] = scanned_at
    return saved


def _row_to_dict(row: sqlite3.Row, include_details: bool = True) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": row["id"],
        "url": row["url"],
        "normalized_url": row["normalized_url"],
        "domain": row["domain"],
        "registered_domain": row["registered_domain"],
        "scheme": row["scheme"],
        "risk_score": row["risk_score"],
        "risk_level": row["risk_level"],
        "threat_type": row["threat_type"],
        "is_https": bool(row["is_https"]),
        "findings_count": row["findings_count"],
        "scanned_at": row["scanned_at"],
    }
    if include_details:
        item["findings"] = json.loads(row["findings_json"])
        item["features"] = json.loads(row["features_json"])
        item["recommendations"] = json.loads(row["recommendations_json"])
        item["positive_signals"] = json.loads(row["positive_signals_json"])
        item["anatomy"] = json.loads(row["anatomy_json"])
    return item


def save_scan(report: dict[str, Any], db_path: Path | None = None) -> dict[str, Any]:
    """Persist a completed scan report into SQLite and return it with id & timestamp."""
    with _connect(db_path) as conn:
        return _insert_report(conn, report)


def list_scans(
    search: str = "",
    risk_level: str = "",
    limit: int = 25,
    offset: int = 0,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Fetch paginated scan history with optional search and risk level filters."""
    limit = max(1, min(limit, 100))
    offset = max(0, offset)

    clauses: list[str] = []
    params: list[Any] = []

    if search.strip():
        like = f"%{search.strip()}%"
        clauses.append("(url LIKE ? OR domain LIKE ? OR threat_type LIKE ?)")
        params.extend([like, like, like])

    if risk_level.strip() and risk_level.lower() != "all":
        clauses.append("risk_level = ?")
        params.append(risk_level.strip())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with _connect(db_path) as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM scans {where_sql}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM scans {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()

    return {
        "items": [_row_to_dict(r, include_details=False) for r in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def get_scan(scan_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    """Retrieve a single full scan record by ID."""
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return _row_to_dict(row, include_details=True) if row else None


def delete_scan(scan_id: int, db_path: Path | None = None) -> bool:
    """Delete a single scan record. Returns True if a row was removed."""
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cur.rowcount > 0


def clear_scans(db_path: Path | None = None) -> int:
    """Remove all scan history records. Returns count of deleted rows."""
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM scans")
        return cur.rowcount


def get_stats(db_path: Path | None = None) -> dict[str, Any]:
    """Compute aggregate dashboard KPIs, distributions, top threat types, and recent trend."""
    with _connect(db_path) as conn:
        summary = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                COALESCE(AVG(risk_score), 0) AS avg_score,
                SUM(CASE WHEN risk_level = 'Safe' THEN 1 ELSE 0 END) AS safe_count,
                SUM(CASE WHEN risk_level = 'Suspicious' THEN 1 ELSE 0 END) AS suspicious_count,
                SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END) AS high_count,
                SUM(CASE WHEN risk_level = 'Critical Threat' THEN 1 ELSE 0 END) AS critical_count,
                SUM(CASE WHEN is_https = 1 THEN 1 ELSE 0 END) AS https_count
            FROM scans
            """
        ).fetchone()

        threat_rows = conn.execute(
            """
            SELECT threat_type, COUNT(*) AS cnt
            FROM scans
            GROUP BY threat_type
            ORDER BY cnt DESC, threat_type ASC
            LIMIT 6
            """
        ).fetchall()

        domain_rows = conn.execute(
            """
            SELECT domain, MAX(risk_score) AS max_score, COUNT(*) AS cnt, MAX(risk_level) AS last_level
            FROM scans
            WHERE risk_level != 'Safe'
            GROUP BY domain
            ORDER BY max_score DESC, cnt DESC
            LIMIT 6
            """
        ).fetchall()

        recent_rows = conn.execute(
            """
            SELECT id, domain, risk_score, risk_level, scanned_at
            FROM scans
            ORDER BY id DESC
            LIMIT 14
            """
        ).fetchall()

    total = int(summary["total"] or 0)
    return {
        "total_scans": total,
        "avg_risk_score": round(float(summary["avg_score"] or 0), 1),
        "safe_count": int(summary["safe_count"] or 0),
        "suspicious_count": int(summary["suspicious_count"] or 0),
        "high_count": int(summary["high_count"] or 0),
        "critical_count": int(summary["critical_count"] or 0),
        "https_rate": round((int(summary["https_count"] or 0) / total) * 100, 1) if total else 0.0,
        "distribution": [
            {"level": "Safe", "count": int(summary["safe_count"] or 0)},
            {"level": "Suspicious", "count": int(summary["suspicious_count"] or 0)},
            {"level": "High Risk", "count": int(summary["high_count"] or 0)},
            {"level": "Critical Threat", "count": int(summary["critical_count"] or 0)},
        ],
        "threat_types": [{"threat_type": r["threat_type"], "count": r["cnt"]} for r in threat_rows],
        "top_flagged_domains": [
            {"domain": r["domain"], "max_score": r["max_score"], "count": r["cnt"], "risk_level": r["last_level"]}
            for r in domain_rows
        ],
        "recent_trend": [
            {
                "id": r["id"],
                "domain": r["domain"],
                "risk_score": r["risk_score"],
                "risk_level": r["risk_level"],
                "scanned_at": r["scanned_at"],
            }
            for r in reversed(recent_rows)
        ],
    }


def _safe_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection when exporting untrusted URLs to CSV."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def export_scans_csv(search: str = "", risk_level: str = "", db_path: Path | None = None) -> str:
    """Export matching scan records as a safe RFC 4180 CSV string."""
    clauses: list[str] = []
    params: list[Any] = []
    if search.strip():
        like = f"%{search.strip()}%"
        clauses.append("(url LIKE ? OR domain LIKE ? OR threat_type LIKE ?)")
        params.extend([like, like, like])
    if risk_level.strip() and risk_level.lower() != "all":
        clauses.append("risk_level = ?")
        params.append(risk_level.strip())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with _connect(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM scans {where_sql} ORDER BY id DESC",
            params,
        ).fetchall()

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "ID", "Scanned At (UTC)", "URL", "Domain", "Registered Domain",
        "HTTPS", "Risk Score", "Risk Level", "Threat Type", "Findings Count",
    ])
    for r in rows:
        writer.writerow([
            r["id"],
            r["scanned_at"],
            _safe_csv_cell(r["url"]),
            _safe_csv_cell(r["domain"]),
            _safe_csv_cell(r["registered_domain"]),
            "Yes" if r["is_https"] else "No",
            r["risk_score"],
            r["risk_level"],
            _safe_csv_cell(r["threat_type"]),
            r["findings_count"],
        ])
    return buffer.getvalue()
