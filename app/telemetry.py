import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from uuid import NAMESPACE_URL, uuid5

from pydantic import AwareDatetime

from app.inventory import Inventory, MeasurementPoint
from app.schemas import Contract, Identifier


SignalState = Literal["up", "down", "missing", "expected_deny"]
Provenance = Literal["live", "replay"]


class TelemetryEvent(Contract):
    id: Identifier
    point_id: Identifier
    evidence_id: Identifier
    observed_at: AwareDatetime
    state: SignalState
    provenance: Provenance


class TelemetryStore:
    def __init__(self, path: Path, inventory: Inventory):
        self.path = path
        self.inventory = inventory
        self.points = {point.id: point for point in inventory.points}
        self.sources = {source.id: source for source in inventory.sources}
        with closing(sqlite3.connect(path, timeout=5)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS telemetry_events (
                site_id TEXT NOT NULL, revision TEXT NOT NULL, point_id TEXT NOT NULL,
                provenance TEXT NOT NULL, observed REAL NOT NULL, id TEXT NOT NULL, record TEXT NOT NULL,
                PRIMARY KEY (site_id, revision, id))""")
            db.execute("""CREATE INDEX IF NOT EXISTS telemetry_latest ON telemetry_events
                (site_id, revision, provenance, point_id, observed DESC, id DESC)""")

    def append(self, events: list[TelemetryEvent]) -> int:
        for event in events:
            point = self.points.get(event.point_id)
            if point is None or (event.provenance == "live" and self.sources[point.source_id].kind == "replay"):
                raise ValueError("Observation has an unknown point or invalid provenance")
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            result = db.executemany("""INSERT INTO telemetry_events
                (site_id, revision, point_id, provenance, observed, id, record)
                VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(site_id, revision, id) DO NOTHING""",
                ((self.inventory.site_id, self.inventory.revision, event.point_id, event.provenance,
                  event.observed_at.timestamp(), event.id, event.model_dump_json()) for event in events))
            return result.rowcount

    def latest(self, now: datetime, provenance: Provenance) -> dict[str, TelemetryEvent]:
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            rows = db.execute("""SELECT record FROM (
                SELECT record, ROW_NUMBER() OVER (PARTITION BY point_id ORDER BY observed DESC, id DESC) AS rank
                FROM telemetry_events WHERE site_id = ? AND revision = ? AND provenance = ? AND observed <= ?
                ) WHERE rank = 1""", (self.inventory.site_id, self.inventory.revision,
                                        provenance, now.timestamp()))
            latest = [TelemetryEvent.model_validate_json(row[0]) for row in rows]
        return {sample.point_id: sample for sample in latest if sample.point_id in self.points}

    def is_fresh(self, sample: TelemetryEvent, now: datetime) -> bool:
        return (now - sample.observed_at).total_seconds() <= self.points[sample.point_id].ttl_seconds

    def current(self, now: datetime, provenance: Provenance) -> dict[str, TelemetryEvent]:
        return {key: sample for key, sample in self.latest(now, provenance).items() if self.is_fresh(sample, now)}


class ContainerlabTelemetry:
    def __init__(self, store: TelemetryStore):
        self.store = store
        self.probes: dict[str, list[MeasurementPoint]] = {}
        for point in self.store.points.values():
            if point.runner_probe_id:
                self.probes.setdefault(point.runner_probe_id, []).append(point)
        self.heartbeat_points = [point for point in self.store.points.values() if point.signal == "heartbeat"
                                 and self.store.sources[point.source_id].kind == "containerlab"]

    @staticmethod
    def state(point: MeasurementPoint, record: dict) -> SignalState:
        status = record["status"]
        if status == "missing":
            return "missing"
        if point.signal in {"carrier", "uplink", "port_admin", "device"}:
            details = record["evidence"]
            if record["probe"] != "interface" or not isinstance(details.get("up"), bool):
                return "missing"
            if point.signal in {"port_admin", "device"}:
                return "up" if details["up"] else "down"
            return {"UP": "up", "DOWN": "down", "LOWERLAYERDOWN": "down"}.get(details.get("operstate"), "missing")
        return {"healthy": "up", "failed": "down", "expected_deny": "expected_deny"}.get(status, "missing")

    @staticmethod
    def event(point: MeasurementPoint, evidence_id: str, observed: datetime, state: SignalState) -> TelemetryEvent:
        return TelemetryEvent(id=uuid5(NAMESPACE_URL, f"condonet:{point.id}:{evidence_id}").hex,
                              point_id=point.id, evidence_id=evidence_id, observed_at=observed,
                              state=state, provenance="live")

    def record_probe(self, record: dict) -> None:
        points = self.probes.get(record["probe_id"], ())
        if points:
            timestamp = datetime.fromisoformat(record["timestamp"])
            self.store.append([self.event(point, record["id"], timestamp, self.state(point, record))
                               for point in points])

    def heartbeat(self) -> None:
        if self.heartbeat_points:
            timestamp = datetime.now(timezone.utc)
            identifier = uuid5(NAMESPACE_URL, f"condonet:heartbeat:{timestamp.isoformat()}").hex
            self.store.append([self.event(point, identifier, timestamp, "up") for point in self.heartbeat_points])
