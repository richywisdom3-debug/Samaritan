"""SQLite persistence with versioned, additive-only migrations.

No ORM is used: the schema is small, the queries are explicit and parameterised,
and migrations are applied in order without ever dropping user data.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from ..errors import ConflictError, NotFoundError
from ..utils import new_id, utc_now

SCHEMA_VERSION = 11

# Identifiers that may be interpolated into SQL. Anything else is refused, so a
# table name can never become a query fragment.
KNOWN_TABLES = frozenset(
    {
        "projects",
        "audits",
        "events",
        "tasks",
        "checkpoints",
        "programs",
        "policy_snapshots",
        "policy_sources",
        "research_sources",
        "program_research",
        "onboarding_state",
        "scope_decisions",
        "repositories",
        "findings",
        "finding_transitions",
        "evidence",
        "poc_runs",
        "reports",
        "reviews",
        "agent_runs",
        "inventory",
        "approvals",
        "console_messages",
        "attachments",
    }
)

MIGRATIONS: tuple[tuple[int, str], ...] = (
    (
        1,
        """
        CREATE TABLE IF NOT EXISTS projects (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audits (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES projects(id),
            name TEXT NOT NULL,
            program_id TEXT,
            repository_url TEXT NOT NULL DEFAULT '',
            commit_sha TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'NEW',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            error TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_audits_project ON audits(project_id);
        """,
    ),
    (
        2,
        """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id TEXT,
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_events_audit ON events(audit_id, id);
        CREATE TABLE IF NOT EXISTS tasks (
            id TEXT PRIMARY KEY,
            audit_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            payload TEXT NOT NULL DEFAULT '{}',
            status TEXT NOT NULL DEFAULT 'PENDING',
            attempts INTEGER NOT NULL DEFAULT 0,
            result TEXT NOT NULL DEFAULT '',
            error TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_tasks_audit ON tasks(audit_id, status);
        CREATE TABLE IF NOT EXISTS checkpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id TEXT NOT NULL,
            stage TEXT NOT NULL,
            state TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """,
    ),
    (
        3,
        """
        CREATE TABLE IF NOT EXISTS programs (
            id TEXT PRIMARY KEY,
            platform TEXT NOT NULL,
            slug TEXT NOT NULL,
            name TEXT NOT NULL,
            url TEXT NOT NULL,
            UNIQUE(platform, slug)
        );
        CREATE TABLE IF NOT EXISTS policy_snapshots (
            id TEXT PRIMARY KEY,
            program_id TEXT NOT NULL REFERENCES programs(id),
            version INTEGER NOT NULL,
            retrieved_at TEXT NOT NULL,
            source_url TEXT NOT NULL,
            status TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            payload TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_policy_program ON policy_snapshots(program_id, version);
        CREATE TABLE IF NOT EXISTS scope_decisions (
            id TEXT PRIMARY KEY,
            audit_id TEXT NOT NULL,
            policy_snapshot_id TEXT NOT NULL,
            asset TEXT NOT NULL,
            activity TEXT NOT NULL,
            state TEXT NOT NULL,
            rationale TEXT NOT NULL,
            policy_excerpt TEXT NOT NULL DEFAULT '',
            source_url TEXT NOT NULL DEFAULT '',
            reviewer TEXT NOT NULL DEFAULT 'system',
            created_at TEXT NOT NULL
        );
        """,
    ),
    (
        4,
        """
        CREATE TABLE IF NOT EXISTS repositories (
            id TEXT PRIMARY KEY,
            audit_id TEXT NOT NULL,
            url TEXT NOT NULL,
            local_path TEXT NOT NULL,
            commit_sha TEXT NOT NULL,
            retrieved_at TEXT NOT NULL,
            source TEXT NOT NULL DEFAULT 'git',
            integrity TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            audit_id TEXT NOT NULL,
            title TEXT NOT NULL,
            state TEXT NOT NULL,
            technical_class TEXT NOT NULL DEFAULT '',
            severity TEXT NOT NULL DEFAULT 'UNRATED',
            confidence TEXT NOT NULL DEFAULT 'LOW',
            impact_label TEXT NOT NULL DEFAULT '',
            impact_id TEXT NOT NULL DEFAULT '',
            impact_severity TEXT NOT NULL DEFAULT '',
            impact_snapshot_id TEXT NOT NULL DEFAULT '',
            scope_decision_id TEXT NOT NULL DEFAULT '',
            file TEXT NOT NULL DEFAULT '',
            function TEXT NOT NULL DEFAULT '',
            line_start INTEGER,
            line_end INTEGER,
            root_cause TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            preconditions TEXT NOT NULL DEFAULT '',
            remediation TEXT NOT NULL DEFAULT '',
            duplicate_of TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT 'system',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_findings_audit ON findings(audit_id, state);
        CREATE TABLE IF NOT EXISTS finding_transitions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id TEXT NOT NULL,
            from_state TEXT NOT NULL,
            to_state TEXT NOT NULL,
            actor TEXT NOT NULL DEFAULT 'system',
            reason TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS evidence (
            id TEXT PRIMARY KEY,
            audit_id TEXT NOT NULL,
            finding_id TEXT,
            kind TEXT NOT NULL,
            label TEXT NOT NULL,
            path TEXT NOT NULL DEFAULT '',
            content TEXT NOT NULL DEFAULT '',
            sha256 TEXT NOT NULL,
            size INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence(finding_id);
        CREATE TABLE IF NOT EXISTS poc_runs (
            id TEXT PRIMARY KEY,
            finding_id TEXT NOT NULL,
            command TEXT NOT NULL,
            workdir TEXT NOT NULL,
            exit_code INTEGER,
            stdout TEXT NOT NULL DEFAULT '',
            stderr TEXT NOT NULL DEFAULT '',
            duration_ms INTEGER NOT NULL DEFAULT 0,
            outcome TEXT NOT NULL,
            environment TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        """,
    ),
    (
        5,
        """
        CREATE TABLE IF NOT EXISTS reports (
            id TEXT PRIMARY KEY,
            audit_id TEXT NOT NULL,
            finding_id TEXT,
            kind TEXT NOT NULL,
            version INTEGER NOT NULL,
            format TEXT NOT NULL,
            path TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            created_at TEXT NOT NULL,
            review_state TEXT NOT NULL DEFAULT 'DRAFT',
            note TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_reports_audit ON reports(audit_id, kind);
        CREATE TABLE IF NOT EXISTS reviews (
            id TEXT PRIMARY KEY,
            finding_id TEXT NOT NULL,
            reviewer TEXT NOT NULL,
            verdict TEXT NOT NULL,
            rationale TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS agent_runs (
            id TEXT PRIMARY KEY,
            audit_id TEXT NOT NULL,
            agent TEXT NOT NULL,
            status TEXT NOT NULL,
            input_hash TEXT NOT NULL DEFAULT '',
            output TEXT NOT NULL DEFAULT '',
            model TEXT NOT NULL DEFAULT '',
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL DEFAULT '',
            duration_ms INTEGER NOT NULL DEFAULT 0,
            error TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_agent_runs_audit ON agent_runs(audit_id, agent);
        """,
    ),
    (
        6,
        """
        CREATE TABLE IF NOT EXISTS inventory (
            id TEXT PRIMARY KEY,
            audit_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            file TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_inventory_audit ON inventory(audit_id, kind);
        CREATE TABLE IF NOT EXISTS approvals (
            id TEXT PRIMARY KEY,
            audit_id TEXT NOT NULL,
            action TEXT NOT NULL,
            subject TEXT NOT NULL,
            granted_by TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        """,
    ),
    (
        7,
        """
        CREATE TABLE IF NOT EXISTS console_messages (
            id TEXT PRIMARY KEY,
            thread_id TEXT NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            intent TEXT NOT NULL DEFAULT '',
            model TEXT NOT NULL DEFAULT '',
            provider TEXT NOT NULL DEFAULT '',
            duration_ms INTEGER NOT NULL DEFAULT 0,
            detail TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_console_thread
            ON console_messages(thread_id, created_at);
        """,
    ),
    (
        8,
        """
        CREATE TABLE IF NOT EXISTS attachments (
            id TEXT PRIMARY KEY,
            audit_id TEXT NOT NULL REFERENCES audits(id),
            finding_id TEXT NOT NULL DEFAULT '',
            label TEXT NOT NULL DEFAULT '',
            filename TEXT NOT NULL DEFAULT '',
            mime TEXT NOT NULL,
            width INTEGER NOT NULL DEFAULT 0,
            height INTEGER NOT NULL DEFAULT 0,
            size INTEGER NOT NULL DEFAULT 0,
            sha256 TEXT NOT NULL,
            path TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_attachments_finding
            ON attachments(finding_id);
        CREATE INDEX IF NOT EXISTS idx_attachments_audit
            ON attachments(audit_id);
        """,
    ),
    (
        9,
        """
        CREATE TABLE IF NOT EXISTS policy_sources (
            snapshot_id TEXT PRIMARY KEY,
            source_url TEXT NOT NULL,
            retrieved_at TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            raw_content TEXT NOT NULL,
            fetched_url TEXT NOT NULL DEFAULT ''
        );
        """,
    ),
    (
        10,
        """
        CREATE TABLE IF NOT EXISTS research_sources (
            id TEXT PRIMARY KEY,
            program_id TEXT NOT NULL,
            snapshot_id TEXT NOT NULL,
            title TEXT NOT NULL,
            url TEXT NOT NULL,
            source_type TEXT NOT NULL,
            status TEXT NOT NULL,
            accessed_at TEXT NOT NULL,
            content_sha256 TEXT NOT NULL DEFAULT '',
            excerpt TEXT NOT NULL DEFAULT '',
            local_path TEXT NOT NULL DEFAULT '',
            notes TEXT NOT NULL DEFAULT '',
            UNIQUE(program_id, url)
        );
        CREATE INDEX IF NOT EXISTS idx_research_sources_program
            ON research_sources(program_id, source_type);
        CREATE TABLE IF NOT EXISTS program_research (
            id TEXT PRIMARY KEY,
            program_id TEXT NOT NULL,
            snapshot_id TEXT NOT NULL,
            item TEXT NOT NULL,
            status TEXT NOT NULL,
            evidence TEXT NOT NULL DEFAULT '',
            source_urls TEXT NOT NULL DEFAULT '[]',
            actor TEXT NOT NULL DEFAULT 'human:operator',
            updated_at TEXT NOT NULL,
            UNIQUE(program_id, item)
        );
        CREATE INDEX IF NOT EXISTS idx_program_research_program
            ON program_research(program_id, item);
        """,
    ),
    (
        11,
        """
        CREATE TABLE IF NOT EXISTS onboarding_state (
            id TEXT PRIMARY KEY,
            completed INTEGER NOT NULL DEFAULT 0,
            skipped INTEGER NOT NULL DEFAULT 0,
            mode TEXT NOT NULL DEFAULT 'beginner',
            current_step INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );
        """,
    ),
)


class Database:
    """Thread-safe SQLite wrapper. One connection per thread."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._column_cache: dict[str, set[str]] = {}

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    @property
    def conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
        return conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Atomic write scope. Nested use becomes a SAVEPOINT.

        Without nesting support, a caller already inside a transaction (or an
        ``insert`` that starts one) would raise "cannot start a transaction within
        a transaction" and abort the whole outer unit.
        """
        conn = self.conn
        if getattr(self._local, "tx_depth", 0) > 0:
            name = f"sp_{self._local.tx_depth}"
            conn.execute(f"SAVEPOINT {name}")
            self._local.tx_depth += 1
            try:
                yield conn
            except BaseException:
                conn.execute(f"ROLLBACK TO SAVEPOINT {name}")
                conn.execute(f"RELEASE SAVEPOINT {name}")
                self._local.tx_depth -= 1
                raise
            else:
                conn.execute(f"RELEASE SAVEPOINT {name}")
                self._local.tx_depth -= 1
            return
        conn.execute("BEGIN IMMEDIATE")
        self._local.tx_depth = 1
        try:
            yield conn
        except BaseException:
            conn.execute("ROLLBACK")
            self._local.tx_depth = 0
            raise
        else:
            conn.execute("COMMIT")
            self._local.tx_depth = 0

    def migrate(self) -> int:
        conn = self.conn
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL, applied_at TEXT NOT NULL)"
        )
        row = conn.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()
        current = row["v"] or 0
        if current > SCHEMA_VERSION:
            raise ConflictError(
                f"Database schema v{current} is newer than supported v{SCHEMA_VERSION}"
            )
        for version, script in MIGRATIONS:
            if version <= current:
                continue
            # ``executescript`` commits implicitly, so migrations run in autocommit
            # mode. Every statement is additive and idempotent (IF NOT EXISTS), so a
            # migration interrupted before its version row is written is safe to
            # re-run; no data is ever dropped.
            conn.executescript(script)
            conn.execute(
                "INSERT INTO schema_version (version, applied_at) VALUES (?, ?)",
                (version, utc_now()),
            )
            current = version
        return current

    def schema_version(self) -> int:
        try:
            row = self.conn.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()
        except sqlite3.OperationalError:
            return 0
        return row["v"] or 0

    # ---- generic helpers -------------------------------------------------
    def query(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        rows = self.conn.execute(sql, tuple(params)).fetchall()
        return [dict(r) for r in rows]

    def query_one(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        row = self.conn.execute(sql, tuple(params)).fetchone()
        return dict(row) if row else None

    def execute(self, sql: str, params: Sequence[Any] = ()) -> None:
        with self.transaction():
            self.conn.execute(sql, tuple(params))

    def insert(self, table: str, values: dict[str, Any]) -> None:
        if table not in KNOWN_TABLES:
            raise ValueError(f"Refusing to insert into unknown table {table!r}")
        if not isinstance(values, dict) or not values:
            raise ValueError("insert() requires a non-empty dict of columns")
        # Column names were interpolated with only the table checked against
        # KNOWN_TABLES: a dict key such as `x) VALUES (?); --` would inject SQL.
        # Columns are now verified against the table's own schema.
        columns = self._columns(table)
        bad = [key for key in values if key not in columns]
        if bad:
            raise ValueError(f"Unknown column(s) for {table}: {bad}")
        cols = ", ".join(values)
        placeholders = ", ".join("?" for _ in values)
        with self.transaction():
            self.conn.execute(
                f"INSERT INTO {table} ({cols}) VALUES ({placeholders})",  # noqa: S608
                tuple(values.values()),
            )

    def _columns(self, table: str) -> set[str]:
        cache = self._column_cache
        if table not in cache:
            rows = self.conn.execute(f"PRAGMA table_info({table})").fetchall()
            cache[table] = {row[1] for row in rows}
        return cache[table]

    def record_event(
        self,
        entity_type: str,
        entity_id: str,
        action: str,
        detail: dict[str, Any] | None = None,
        audit_id: str | None = None,
    ) -> None:
        self.insert(
            "events",
            {
                "audit_id": audit_id,
                "entity_type": entity_type,
                "entity_id": entity_id,
                "action": action,
                "detail": json.dumps(detail or {}, default=str),
                "created_at": utc_now(),
            },
        )

    def require(self, table: str, entity_id: str) -> dict[str, Any]:
        # Interpolated identifier: refuse anything not in the fixed table list so a
        # caller can never turn a table name into SQL.
        if table not in KNOWN_TABLES:
            raise ValueError(f"Refusing to read from unknown table {table!r}")
        row = self.query_one(
            f"SELECT * FROM {table} WHERE id = ?", (entity_id,)  # noqa: S608
        )
        if row is None:
            raise NotFoundError(f"{table[:-1].capitalize()} not found: {entity_id}")
        return row

    def backup(self, destination: Path) -> Path:
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        target = sqlite3.connect(destination)
        try:
            self.conn.backup(target)
        finally:
            target.close()
        return destination

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None


def open_database(path: Path) -> Database:
    db = Database(path)
    db.migrate()
    return db


def timed() -> float:
    return time.perf_counter()


def new_event_id() -> str:
    return new_id("evt")
