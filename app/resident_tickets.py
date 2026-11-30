import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal
from uuid import uuid4

from pydantic import AwareDatetime, Field

from app.schemas import Contract, Identifier


Description = Annotated[str, Field(max_length=1000)]


class TicketDetails(Contract):
    symptom: Literal["wifi_missing", "wifi_join_failed", "wifi_no_internet", "slow_or_intermittent",
                     "one_app_or_site", "wired_no_internet", "unknown"]
    started_at: AwareDatetime | None = None
    start_estimate: Literal["minutes", "hours", "today", "earlier", "unknown"] = "unknown"
    device_count: Annotated[int, Field(ge=1, le=1000)] | None = None
    ongoing: bool | None = None
    description: Description = ""


class TicketCorrection(Contract):
    description: Description


class ResidentTicket(Contract):
    id: Identifier
    apartment_id: Identifier
    received_at: AwareDatetime
    status: str
    details: TicketDetails


class TicketConflict(ValueError):
    pass


class ResidentTicketStore:
    def __init__(self, path: Path, site_id: str):
        self.path = path
        self.site_id = site_id
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS resident_tickets (
                id TEXT PRIMARY KEY, apartment_id TEXT NOT NULL, account TEXT NOT NULL,
                request_id TEXT NOT NULL, request_hash TEXT NOT NULL, received_at TEXT NOT NULL,
                status TEXT NOT NULL, details TEXT NOT NULL, UNIQUE(account, request_id))""")
            db.execute("""CREATE INDEX IF NOT EXISTS resident_tickets_owner
                ON resident_tickets(account, apartment_id, received_at DESC)""")
            db.execute("""CREATE TABLE IF NOT EXISTS resident_ticket_links (
                ticket_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, linked_at TEXT NOT NULL)""")

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.row_factory = sqlite3.Row
            yield db

    @staticmethod
    def ticket(row: sqlite3.Row) -> ResidentTicket:
        return ResidentTicket(id=row["id"], apartment_id=row["apartment_id"],
                              received_at=datetime.fromisoformat(row["received_at"]),
                              status=row["status"], details=TicketDetails.model_validate_json(row["details"]))

    def submit(self, apartment_id: str, account: str, request_id: str, details: TicketDetails) -> ResidentTicket:
        payload = details.model_dump_json()
        request_hash = sha256(f"{apartment_id}\n{payload}".encode()).hexdigest()
        now = datetime.now(timezone.utc)
        timestamp = now.isoformat()
        with self.connect() as db:
            inserted = db.execute("""INSERT INTO resident_tickets
                (id, apartment_id, account, request_id, request_hash, received_at, status, details)
                VALUES (?, ?, ?, ?, ?, ?, 'received', ?) ON CONFLICT(account, request_id) DO NOTHING""",
                (uuid4().hex, apartment_id, account, request_id, request_hash, timestamp, payload))
            row = db.execute("SELECT * FROM resident_tickets WHERE account = ? AND request_id = ?",
                             (account, request_id)).fetchone()
            if row["request_hash"] != request_hash:
                raise TicketConflict("Idempotency key belongs to a different submission")
            ticket = self.ticket(row)
            if inserted.rowcount:
                incident = self.match_incident(db, apartment_id, details.started_at or now)
                if incident:
                    self.link(db, ticket.id, incident, timestamp)
                    ticket.status = "checking"
            return ticket

    def match_incident(self, db, apartment_id, started_at):
        window = timedelta(hours=2)
        row = db.execute("""SELECT id FROM network_incidents
            WHERE site_id = ? AND provenance IN ('live', 'reported') AND closed_at IS NULL
              AND julianday(opened_at) <= julianday(?) AND julianday(last_seen_at) >= julianday(?)
              AND EXISTS (SELECT 1 FROM json_each(finding, '$.affected_apartments') WHERE value = ?)
            ORDER BY last_seen_at DESC, id LIMIT 1""", (self.site_id, (started_at + window).isoformat(),
                                                         (started_at - window).isoformat(), apartment_id)).fetchone()
        return row["id"] if row else None

    @staticmethod
    def link(db, ticket_id, incident_id, timestamp):
        db.execute("INSERT INTO resident_ticket_links VALUES (?, ?, ?)", (ticket_id, incident_id, timestamp))
        db.execute("UPDATE resident_tickets SET status = 'checking' WHERE id = ?", (ticket_id,))

    def list(self, apartment_id: str, account: str) -> list[ResidentTicket]:
        with self.connect() as db:
            rows = db.execute("""SELECT * FROM resident_tickets WHERE apartment_id = ? AND account = ?
                ORDER BY received_at DESC, id DESC""", (apartment_id, account))
            return [self.ticket(row) for row in rows]

    def get(self, apartment_id: str, account: str, ticket_id: str) -> ResidentTicket | None:
        with self.connect() as db:
            row = self.find(db, apartment_id, account, ticket_id)
            return self.ticket(row) if row else None

    @staticmethod
    def find(db, apartment_id: str, account: str, ticket_id: str):
        return db.execute("SELECT * FROM resident_tickets WHERE id = ? AND apartment_id = ? AND account = ?",
                          (ticket_id, apartment_id, account)).fetchone()

    def correct(self, apartment_id: str, account: str, ticket_id: str,
                correction: TicketCorrection) -> ResidentTicket | None:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = self.find(db, apartment_id, account, ticket_id)
            if row is None:
                return None
            ticket = self.ticket(row)
            if ticket.status != "received":
                raise TicketConflict("Only a newly received ticket can be corrected")
            ticket.details.description = correction.description
            db.execute("UPDATE resident_tickets SET details = ? WHERE id = ?",
                       (ticket.details.model_dump_json(), ticket_id))
            return ticket
