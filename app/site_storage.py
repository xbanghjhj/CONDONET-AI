import argparse
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Literal

from pydantic import TypeAdapter

from app.schemas import Identifier


DatabaseKind = Literal["incidents", "approvals"]
TABLES: dict[DatabaseKind, tuple[str, ...]] = {
    "incidents": ("incidents", "evidence", "agent_checkpoints", "runbook_versions", "resident_tickets",
                  "resident_ticket_links", "telemetry_events", "network_incidents", "field_work", "field_history",
                  "knowledge_cases", "knowledge_releases", "knowledge_active", "knowledge_history"),
    "approvals": ("remediation_approvals", "remediation_audit"),
}


class StorageScopeError(ValueError):
    pass


def table_names(connection: sqlite3.Connection) -> set[str]:
    return {row[0] for row in connection.execute("SELECT name FROM sqlite_schema WHERE type = 'table'")}


def scope_record(connection: sqlite3.Connection) -> tuple[str | None, str | None, str] | None:
    if "condonet_storage_scope" not in table_names(connection):
        return None
    row = connection.execute("SELECT site_id, lab, kind FROM condonet_storage_scope WHERE singleton = 1").fetchone()
    if row is None:
        raise StorageScopeError("Storage scope table lacks its scope record")
    return row


def write_scope(connection: sqlite3.Connection, site_id: str | None, lab: str | None, kind: DatabaseKind):
    connection.execute("""CREATE TABLE condonet_storage_scope (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1), site_id TEXT, lab TEXT, kind TEXT NOT NULL,
        CHECK ((site_id IS NULL) = (lab IS NULL)))""")
    connection.execute("INSERT INTO condonet_storage_scope VALUES (1, ?, ?, ?)", (site_id, lab, kind))


def bind_empty_or_scoped(path: Path, site_id: str, lab: str, kind: DatabaseKind) -> None:
    adapter = TypeAdapter(Identifier)
    adapter.validate_python(site_id)
    adapter.validate_python(lab)
    with closing(sqlite3.connect(path, timeout=5)) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        scope = scope_record(connection)
        if scope == (site_id, lab, kind):
            return
        if scope is not None:
            raise StorageScopeError("Database is quarantined or belongs to a different site, lab or purpose")
        tables = table_names(connection)
        if tables.intersection(TABLES["approvals" if kind == "incidents" else "incidents"]):
            raise StorageScopeError("Database has the wrong kind of legacy tables")
        if any(connection.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() for table in TABLES[kind]
               if table in tables):
            raise StorageScopeError("Migrate the populated legacy database before binding it to a site")
        write_scope(connection, site_id, lab, kind)


def require_legacy_storage(path: Path) -> None:
    if path.exists():
        with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as connection:
            if scope_record(connection) is not None:
                raise StorageScopeError("Site-scoped and quarantined databases are unavailable in legacy mode")


def migrate_legacy(source: Path, destination: Path, kind: DatabaseKind,
                   site_id: str | None = None, lab: str | None = None) -> None:
    if (site_id is None) != (lab is None):
        raise StorageScopeError("Supply both verified site and lab, or omit both to quarantine")
    if site_id is not None:
        TypeAdapter(Identifier).validate_python(site_id)
        TypeAdapter(Identifier).validate_python(lab)

    created = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(created)
    try:
        with (closing(sqlite3.connect(f"{source.resolve().as_uri()}?mode=ro", uri=True)) as original,
              closing(sqlite3.connect(destination)) as copy):
            original.backup(copy)
            with copy:
                copy.execute("BEGIN IMMEDIATE")
                if scope_record(copy) is not None:
                    raise StorageScopeError("Source already has a site or quarantine scope")
                tables = table_names(copy)
                if not set(TABLES[kind][:2]) <= tables:
                    raise StorageScopeError("Source does not contain the required legacy tables")
                if (kind == "approvals" and site_id is not None and copy.execute(
                        "SELECT 1 FROM remediation_approvals WHERE status IN ('running', 'approved') LIMIT 1"
                ).fetchone()):
                    raise StorageScopeError("Wait for active actions to finish before assigning this database to a site")
                if copy.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    raise StorageScopeError("SQLite integrity check failed on the backup")
                write_scope(copy, site_id, lab, kind)
    except BaseException:
        destination.unlink()
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description="Copy legacy CondoNet SQLite state into a site or quarantine.")
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--destination", required=True, type=Path)
    parser.add_argument("--kind", required=True, choices=tuple(TABLES))
    parser.add_argument("--site")
    parser.add_argument("--lab")
    args = parser.parse_args()
    try:
        migrate_legacy(args.source, args.destination, args.kind, args.site, args.lab)
    except (OSError, ValueError, sqlite3.DatabaseError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
