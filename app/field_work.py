from datetime import datetime, timezone
from typing import Annotated, Literal
from uuid import uuid4

from pydantic import Field

from app.network_diagnosis import Finding
from app.identity import Subject
from app.knowledge import KnowledgeFacts, KnowledgeRepository
from app.resident_tickets import ResidentTicketStore
from app.schemas import Contract


Note = Annotated[str, Field(min_length=1, max_length=1500)]


class FieldNote(Contract):
    note: Note


class WorkAssignment(Contract):
    subject: Subject


class Verification(FieldNote):
    result: Literal["restored", "still_failing"]
    method: Literal["probe", "field"]
    knowledge: KnowledgeFacts = Field(default_factory=KnowledgeFacts)


class WorkConflict(ValueError):
    pass


class FieldWorkflow:
    def __init__(self, tickets: ResidentTicketStore, revision: str):
        self.tickets = tickets
        self.revision = revision
        with self.tickets.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS field_work (
                incident_id TEXT PRIMARY KEY, assignee TEXT NOT NULL, state TEXT NOT NULL,
                confirmed_cause TEXT, confirmed_at TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS field_history (
                sequence INTEGER PRIMARY KEY, incident_id TEXT NOT NULL, actor TEXT NOT NULL,
                recorded_at TEXT NOT NULL, event TEXT NOT NULL, note TEXT)""")
            db.execute("CREATE INDEX IF NOT EXISTS field_incident_history ON field_history (incident_id, sequence)")

    def find(self, db, incident_id):
        return db.execute("""SELECT * FROM network_incidents WHERE id = ? AND site_id = ?
            AND provenance IN ('live', 'reported')""", (incident_id, self.tickets.site_id)).fetchone()

    def queue(self):
        with self.tickets.connect() as db:
            tickets = db.execute("""SELECT * FROM resident_tickets
                WHERE status IN ('received', 'checking') ORDER BY received_at, id""")
            return [self.tickets.ticket(row) for row in tickets]

    @staticmethod
    def log(db, incident_id, actor, now, event, note=None):
        db.execute("""INSERT INTO field_history (incident_id, actor, recorded_at, event, note)
            VALUES (?, ?, ?, ?, ?)""", (incident_id, actor, now, event, note))

    def view(self, db, incident_id):
        incident = self.find(db, incident_id)
        if incident is None:
            return None
        work = db.execute("SELECT * FROM field_work WHERE incident_id = ?", (incident_id,)).fetchone()
        history = db.execute("SELECT * FROM field_history WHERE incident_id = ? ORDER BY sequence", (incident_id,))
        tickets = db.execute("SELECT ticket_id FROM resident_ticket_links WHERE incident_id = ?", (incident_id,))
        finding = Finding.model_validate_json(incident["finding"])
        if work:
            finding.confirmed_cause = work["confirmed_cause"]
        return {"id": incident_id, "opened_at": incident["opened_at"], "closed_at": incident["closed_at"],
                "revision": incident["revision"], "finding": finding, "work": dict(work) if work else None,
                "history": [dict(row) for row in history], "ticket_ids": [row[0] for row in tickets]}

    def get(self, incident_id):
        with self.tickets.connect() as db:
            return self.view(db, incident_id)

    def claim_ticket(self, ticket_id, actor):
        now = datetime.now(timezone.utc)
        stamp = now.isoformat()
        with self.tickets.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM resident_tickets WHERE id = ?", (ticket_id,)).fetchone()
            if row is None:
                return None
            if row["status"] == "restored":
                raise WorkConflict("This ticket already finished verification")
            linked = db.execute("SELECT incident_id FROM resident_ticket_links WHERE ticket_id = ?", (ticket_id,)).fetchone()
            if linked:
                incident_id = linked["incident_id"]
            else:
                ticket = self.tickets.ticket(row)
                incident_id = self.tickets.match_incident(db, ticket.apartment_id, ticket.details.started_at or now)
                if incident_id is None:
                    incident_id = uuid4().hex
                    finding = Finding(scope="apartment", scope_id=ticket.apartment_id,
                                      affected_apartments=[ticket.apartment_id], observations=[],
                                      hypothesis="resident_report")
                    db.execute("""INSERT INTO network_incidents
                        (id, site_id, scope, scope_id, hypothesis, revision, provenance, opened_at, last_seen_at, finding)
                        VALUES (?, ?, 'apartment', ?, 'resident_report', ?, 'reported', ?, ?, ?)""",
                        (incident_id, self.tickets.site_id, ticket.apartment_id, self.revision, stamp, stamp,
                         finding.model_dump_json()))
                self.tickets.link(db, ticket_id, incident_id, stamp)
            return self.assign(db, incident_id, actor, actor, stamp, claim=True)

    def assign(self, db, incident_id, actor, assignee, stamp, *, claim=False):
        incident = self.find(db, incident_id)
        if incident is None:
            return None
        if incident["closed_at"]:
            raise WorkConflict("The incident is closed")
        work = db.execute("SELECT * FROM field_work WHERE incident_id = ?", (incident_id,)).fetchone()
        if work and work["assignee"] == assignee:
            return self.view(db, incident_id)
        if work and claim:
            raise WorkConflict("The incident is already assigned")
        db.execute("""INSERT INTO field_work (incident_id, assignee, state) VALUES (?, ?, 'assigned')
            ON CONFLICT (incident_id) DO UPDATE SET assignee = excluded.assignee""", (incident_id, assignee))
        self.log(db, incident_id, actor, stamp, "claimed" if claim else "assigned", assignee)
        return self.view(db, incident_id)

    def assign_incident(self, incident_id, actor, assignee=None):
        stamp = datetime.now(timezone.utc).isoformat()
        with self.tickets.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            return self.assign(db, incident_id, actor, assignee or actor, stamp, claim=assignee is None)

    def update(self, incident_id, actor, event, body, verify):
        stamp = datetime.now(timezone.utc).isoformat()
        with self.tickets.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            incident = self.find(db, incident_id)
            if incident is None:
                return None
            work = db.execute("SELECT * FROM field_work WHERE incident_id = ?", (incident_id,)).fetchone()
            if incident["closed_at"] or work is None or work["assignee"] != actor:
                raise WorkConflict("An open incident must be assigned to you")
            if event == "observation":
                if work["state"] not in {"assigned", "checking"}:
                    raise WorkConflict("Record a verification before adding more field observations")
                db.execute("UPDATE field_work SET state = 'checking' WHERE incident_id = ?", (incident_id,))
            elif event == "confirmed":
                if work["state"] != "checking":
                    raise WorkConflict("Record a field observation before confirming the cause")
                db.execute("""UPDATE field_work SET state = 'awaiting_verification', confirmed_cause = ?,
                    confirmed_at = ? WHERE incident_id = ?""", (body.note, stamp, incident_id))
            else:
                if work["state"] != "awaiting_verification":
                    raise WorkConflict("Confirm the cause before verification")
                if body.result == "restored":
                    finding = Finding.model_validate_json(incident["finding"])
                    if body.method == "probe" and not verify(finding.affected_apartments, work["confirmed_at"]):
                        raise WorkConflict("Fresh healthy probes are required after confirmation")
                    db.execute("UPDATE network_incidents SET closed_at = ? WHERE id = ?", (stamp, incident_id))
                    db.execute("UPDATE field_work SET state = 'verified' WHERE incident_id = ?", (incident_id,))
                    db.execute("""UPDATE resident_tickets SET status = 'restored' WHERE id IN
                        (SELECT ticket_id FROM resident_ticket_links WHERE incident_id = ?)""", (incident_id,))
                    KnowledgeRepository.from_field(db, incident_id, finding, body.knowledge, body.method, stamp)
                else:
                    db.execute("UPDATE field_work SET state = 'checking' WHERE incident_id = ?", (incident_id,))
                event = f"{body.result}_{body.method}"
            self.log(db, incident_id, actor, stamp, event, body.note)
            return self.view(db, incident_id)
