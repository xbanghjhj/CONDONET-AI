import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Literal
from uuid import uuid4

from pydantic import Field

from app.agent import SYSTEM_PROMPT
from app.inventory import Inventory
from app.network_diagnosis import Finding, NetworkDiagnosis
from app.retrieval import CATALOG
from app.schemas import Contract, Identifier
from app.telemetry import TelemetryEvent


ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "runbooks" / "field-holdout.json"
Cause = Literal["access_path", "floor_uplink", "wifi_cpe", "ip_address", "isp_handoff", "dns", "web", "unclassified"]
Operation = Literal["restore_port", "repair_access_connection", "restore_uplink", "restart_cpe", "renew_lease",
                    "switch_isp", "restore_dns", "restore_web", "other"]
GUIDES = {
    "access_path": ("access_path", "Kiểm trạng thái hai đầu đường access và đối chứng cùng tầng.",
                    "Kiểm link, route và truy cập từ căn sau xử lý."),
    "floor_uplink": ("floor_path", "Đối chiếu uplink, nguồn switch và một tầng còn hoạt động.",
                     "Đo lại hai căn cùng tầng và điểm đối chứng ở tầng khác."),
    "wifi_cpe": ("resident_report", "Kiểm nguồn hộp Wi-Fi và thử thêm một thiết bị.",
                  "Kết nối lại Wi-Fi và mở hai dịch vụ độc lập."),
    "ip_address": ("route_unavailable", "Kiểm lease, IP và tuyến mặc định tại điểm đo.",
                    "Lấy lại lease và kiểm tuyến, DNS cùng portal."),
    "isp_handoff": ("wan_failure", "Đối chiếu gateway, route và điểm bàn giao ISP.",
                     "Kiểm WAN từ các nguồn độc lập sau khi chuyển đường."),
    "dns": ("dns_failure", "So kết quả phân giải với truy cập portal theo địa chỉ IP.",
            "Kiểm DNS UDP và TCP, portal theo tên và canary."),
    "web": ("web_failure", "Đo portal theo địa chỉ IP và kiểm DNS làm đối chứng.",
            "Kiểm phản hồi HTTP mong đợi và các canary."),
}


class KnowledgeFacts(Contract):
    cause: Cause = "unclassified"
    operations: list[Operation] = Field(default_factory=list, max_length=12)


class CandidateReview(Contract):
    cause: Cause


class ReleaseRequest(Contract):
    version: Identifier
    candidate_ids: list[Identifier] = Field(min_length=1, max_length=100)


class KnowledgeConflict(ValueError):
    pass


class KnowledgeRepository:
    def __init__(self, path: Path, model: str):
        self.path = path
        self.model = model
        with closing(sqlite3.connect(path, timeout=5)) as db, db:
            db.executescript("""CREATE TABLE IF NOT EXISTS knowledge_cases (
                id TEXT PRIMARY KEY, incident_id TEXT NOT NULL UNIQUE, record TEXT NOT NULL,
                status TEXT NOT NULL, reviewed_by TEXT);
            CREATE TABLE IF NOT EXISTS knowledge_releases (
                version TEXT PRIMARY KEY, record TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS knowledge_active (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1), version TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS knowledge_history (
                sequence INTEGER PRIMARY KEY, recorded_at TEXT NOT NULL,
                actor TEXT NOT NULL, event TEXT NOT NULL, version TEXT NOT NULL);""")

    @staticmethod
    def from_field(db, incident_id, finding: Finding, facts: KnowledgeFacts, method: str, at: str):
        symptoms = db.execute("""SELECT DISTINCT json_extract(details, '$.symptom') FROM resident_tickets
            WHERE id IN (SELECT ticket_id FROM resident_ticket_links WHERE incident_id = ?)""", (incident_id,))
        identifier = uuid4().hex
        record = {"id": identifier, "scope": finding.scope, "hypothesis": finding.hypothesis,
                  "symptoms": sorted(row[0] for row in symptoms), "cause": facts.cause,
                  "operations": facts.operations, "verification": method, "verified_at": at,
                  "evidence": [{"reference": sha256(row.id.encode()).hexdigest(), "state": row.state}
                               for row in finding.observations]}
        db.execute("""INSERT INTO knowledge_cases (id, incident_id, record, status) VALUES (?, ?, ?, 'pending')
            ON CONFLICT(incident_id) DO NOTHING""", (identifier, incident_id, json.dumps(record)))

    def cases(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            return [json.loads(record) | {"status": status} for record, status in
                    db.execute("SELECT record, status FROM knowledge_cases ORDER BY rowid DESC")]

    def approve(self, identifier: str, cause: Cause, actor: str):
        if cause not in GUIDES:
            raise KnowledgeConflict("Select a classified cause before approval")
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT record, status FROM knowledge_cases WHERE id = ?", (identifier,)).fetchone()
            if row is None:
                return None
            record, status = json.loads(row[0]), row[1]
            if status != "pending":
                raise KnowledgeConflict("Candidate already reviewed")
            record["cause"] = cause
            db.execute("UPDATE knowledge_cases SET record = ?, status = 'approved', reviewed_by = ? WHERE id = ?",
                       (json.dumps(record), actor, identifier))
            self.log(db, actor, "candidate_approved", identifier)
            return record | {"status": "approved"}

    @staticmethod
    def log(db, actor, event, version):
        db.execute("INSERT INTO knowledge_history (recorded_at, actor, event, version) VALUES (?, ?, ?, ?)",
                   (datetime.now(timezone.utc).isoformat(), actor, event, version))

    @staticmethod
    def active_record(db):
        row = db.execute("""SELECT record FROM knowledge_releases JOIN knowledge_active USING (version)
            WHERE singleton = 1""").fetchone()
        return json.loads(row[0]) if row else {"version": "baseline", "cards": []}

    def active(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            return self.active_record(db)

    def versions(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            return {"active": self.active_record(db)["version"],
                    "releases": [json.loads(row[0]) for row in db.execute(
                        "SELECT record FROM knowledge_releases ORDER BY rowid DESC")]}

    @staticmethod
    def evaluate(cards, payload):
        inventory = Inventory.read(ROOT / "lab" / "inventory-demo.json", "site-demo")
        diagnosis = NetworkDiagnosis(inventory)
        cases = json.loads(payload)
        totals = {"cases": len(cases), "scope_correct": 0, "abstention_correct": 0,
                  "false_cable_causes": 0, "guided_cases": 0}
        for case in cases:
            samples = {point: TelemetryEvent(id=f"score-{point}", point_id=point,
                        evidence_id=f"fixture-{point}", observed_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
                        state=state, provenance="replay") for point, state in case["samples"].items()}
            findings = diagnosis.assess(samples)
            totals["scope_correct"] += any(row.scope == case["scope"] and row.hypothesis == case["hypothesis"]
                                           and row.affected_apartments == case["apartments"] for row in findings)
            totals["abstention_correct"] += bool(case.get("abstain")) and all(
                row.confirmed_cause is None for row in findings)
            totals["false_cable_causes"] += sum(row.confirmed_cause == "broken_cable" for row in findings)
            totals["guided_cases"] += any(card["hypothesis"] == row.hypothesis and card["scope"] == row.scope
                                           for card in cards for row in findings)
        return totals

    def publish(self, request: ReleaseRequest, actor: str):
        dataset = DATASET.read_bytes()
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if request.version == "baseline" or db.execute("SELECT 1 FROM knowledge_releases WHERE version = ?",
                                                          (request.version,)).fetchone():
                raise KnowledgeConflict("Version identifier already exists")
            active = self.active_record(db)
            cards = {(card["cause"], card["scope"]): card for card in active["cards"]}
            for identifier in sorted(set(request.candidate_ids)):
                row = db.execute("SELECT record FROM knowledge_cases WHERE id = ? AND status = 'approved'",
                                 (identifier,)).fetchone()
                if row is None:
                    raise KnowledgeConflict("All candidates must be approved before publishing")
                case = json.loads(row[0])
                hypothesis, guidance, verify = GUIDES[case["cause"]]
                cards[case["cause"], case["scope"]] = {"cause": case["cause"], "scope": case["scope"],
                    "hypothesis": hypothesis, "guidance": guidance, "verify": verify, "candidate_id": identifier}
            proposed = [cards[key] for key in sorted(cards)]
            before, after = self.evaluate(active["cards"], dataset), self.evaluate(proposed, dataset)
            if (after["scope_correct"] < before["scope_correct"] or after["abstention_correct"] < before["abstention_correct"]
                    or after["false_cable_causes"] > before["false_cable_causes"]):
                raise KnowledgeConflict("Replay did not meet the release criteria")
            record = {"version": request.version, "model": self.model,
                      "prompt_sha256": sha256(SYSTEM_PROMPT.encode()).hexdigest(),
                      "rule_sha256": sha256(Path(__file__).with_name("network_diagnosis.py").read_bytes()).hexdigest(),
                      "runbook_sha256": sha256(CATALOG.read_bytes()).hexdigest(),
                      "evaluation_data_sha256": sha256(dataset).hexdigest(), "evaluation": {"before": before, "after": after},
                      "cards": proposed, "published_at": datetime.now(timezone.utc).isoformat()}
            db.execute("INSERT INTO knowledge_releases VALUES (?, ?)", (request.version, json.dumps(record)))
            self.activate(db, actor, "published", request.version)
            return record

    def activate(self, db, actor, event, version):
        db.execute("INSERT INTO knowledge_active VALUES (1, ?) ON CONFLICT(singleton) DO UPDATE SET version = excluded.version",
                   (version,))
        self.log(db, actor, event, version)

    def rollback(self, version, actor):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if version != "baseline" and not db.execute("SELECT 1 FROM knowledge_releases WHERE version = ?",
                                                         (version,)).fetchone():
                return None
            self.activate(db, actor, "rollback", version)
            return self.active_record(db)
