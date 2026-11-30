import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Literal
from uuid import uuid4

from pydantic import AwareDatetime

from app.network_diagnosis import Finding
from app.schemas import Contract, Identifier
from app.telemetry import Provenance


class NetworkIncident(Contract):
    id: Identifier
    opened_at: AwareDatetime
    last_seen_at: AwareDatetime
    revision: Identifier
    origin: Literal["telemetry", "resident_report"]
    finding: Finding


class NetworkIncidentStore:
    def __init__(self, path: Path, site_id: str, revision: str):
        self.path = path
        self.site_id = site_id
        self.revision = revision
        with closing(sqlite3.connect(path, timeout=5)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS network_incidents (
                id TEXT PRIMARY KEY, site_id TEXT NOT NULL, scope TEXT NOT NULL, scope_id TEXT NOT NULL,
                hypothesis TEXT NOT NULL, revision TEXT NOT NULL, provenance TEXT NOT NULL, opened_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL, finding TEXT NOT NULL, closed_at TEXT)""")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS active_network_incident
                ON network_incidents(site_id, provenance, revision, scope, scope_id, hypothesis)
                WHERE closed_at IS NULL""")

    def observe(self, findings: list[Finding], timestamp: datetime, provenance: Provenance) -> None:
        alerts = {"monitoring_missing", "conflicting_measurements", "insufficient_evidence"}
        incidents = [finding for finding in findings if finding.hypothesis not in alerts
                     and any(event.state == "down" for event in finding.observations)]
        if any(event.provenance != provenance for finding in incidents for event in finding.observations):
            raise ValueError("Incident observations must use one verified provenance")
        if incidents:
            occurred = timestamp.isoformat()
            with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
                db.executemany("""INSERT INTO network_incidents
                    (id, site_id, scope, scope_id, hypothesis, revision, provenance, opened_at, last_seen_at, finding)
                    SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (
                        SELECT 1 FROM network_incidents WHERE site_id = ? AND provenance = ? AND revision = ?
                          AND scope = ? AND scope_id = ? AND hypothesis = ? AND julianday(closed_at) >= julianday(?)
                    )
                    ON CONFLICT(site_id, provenance, revision, scope, scope_id, hypothesis) WHERE closed_at IS NULL
                    DO UPDATE SET last_seen_at = excluded.last_seen_at, finding = excluded.finding
                    WHERE julianday(excluded.last_seen_at) >= julianday(network_incidents.last_seen_at)""",
                    [(uuid4().hex, self.site_id, row.scope, row.scope_id, row.hypothesis, self.revision, provenance,
                      occurred, occurred, row.model_dump_json(), self.site_id, provenance, self.revision,
                      row.scope, row.scope_id, row.hypothesis,
                      max(event.observed_at for event in row.observations if event.state == "down").isoformat())
                     for row in incidents])

    def active(self, provenance: Provenance) -> list[NetworkIncident]:
        kinds = (provenance, "reported") if provenance == "live" else (provenance, provenance)
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            rows = db.execute("""SELECT id, opened_at, last_seen_at, revision, finding, provenance FROM network_incidents
                WHERE site_id = ? AND provenance IN (?, ?) AND closed_at IS NULL
                ORDER BY json_array_length(finding, '$.affected_apartments') DESC, last_seen_at DESC, id""",
                              (self.site_id, *kinds))
            return [NetworkIncident(id=identifier, opened_at=datetime.fromisoformat(opened),
                                    last_seen_at=datetime.fromisoformat(last_seen), revision=revision,
                                    origin="resident_report" if source == "reported" else "telemetry",
                                    finding=Finding.model_validate_json(finding))
                    for identifier, opened, last_seen, revision, finding, source in rows]
