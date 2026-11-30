import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.api import ApiSettings, create_app
from app.approvals import ApprovalStore, ClaimRequest
from app.identity import OidcVerifier, Principal
from app.incident_store import Evidence, IncidentStore
from app.inventory import Inventory
from app.network_diagnosis import Finding
from app.network_incidents import NetworkIncidentStore
from app.site_storage import StorageScopeError, bind_empty_or_scoped, migrate_legacy
from app.telemetry import TelemetryEvent, TelemetryStore
from runner.action_socket import ActionClient
from runner.policy import RunnerPolicy
from tests.test_incident_api import ObservedModel, seed_incidents


ISSUER = "https://identity.example.invalid/realms/demo"
AUDIENCE = "condonet-api"


@pytest.fixture
def secured_api(tmp_path, monkeypatch):
    verifier = OidcVerifier(ISSUER, AUDIENCE, f"{ISSUER}/protocol/openid-connect/certs")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    another_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    jwk.update(kid="demo-key", alg="RS256", use="sig")
    monkeypatch.setattr(verifier.keys, "fetch_data", lambda: {"keys": [jwk]})
    path = tmp_path / "access.json"
    directory = {
        "issuer": ISSUER,
        "staff": [{"site_id": "alpha", "subject": "admin-a", "role": "condo_admin"},
                  {"site_id": "beta", "subject": "admin-b", "role": "condo_admin"},
                  {"site_id": "alpha", "subject": "engineer", "role": "provider_engineer"}],
        "apartments": [
            {"site_id": "alpha", "id": "a101", "display_name": "Căn 101 · Tầng 1 · Tòa A",
             "probe_ids": ["resident-dns-udp"]},
            {"site_id": "alpha", "id": "a102", "display_name": "Căn 102 · Tầng 1 · Tòa A"},
            {"site_id": "beta", "id": "a101", "display_name": "Căn 101 · Tầng 1 · Tòa B"},
        ],
        "owners": [{"site_id": "alpha", "apartment_id": "a101", "subject": "owner-1"},
                   {"site_id": "alpha", "apartment_id": "a102", "subject": "owner-2"},
                   {"site_id": "alpha", "apartment_id": "a101", "subject": "former-owner",
                    "valid_until": "2026-10-01T00:00:00Z"},
                   {"site_id": "beta", "apartment_id": "a101", "subject": "owner-1"}],
    }
    path.write_text(json.dumps(directory), encoding="utf-8")
    settings = ApiSettings(tmp_path / "approvals.sqlite", tmp_path / "action.sock", "", "",
                           tmp_path / "incidents.sqlite", site_id="alpha", access_directory=path, oidc=verifier)

    def headers(subject, *, bad_key=False, **overrides):
        now = datetime.now(timezone.utc)
        claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": subject, "typ": "Bearer",
                  "iat": now, "exp": now + timedelta(minutes=5)} | overrides
        token = jwt.encode(claims, another_key if bad_key else private_key,
                           algorithm="RS256", headers={"kid": "demo-key"})
        return {"Authorization": f"Bearer {token}"}

    return settings, directory, headers


def test_site_approval_requires_valid_token_and_own_admin_scope(secured_api, monkeypatch):
    settings, _, headers = secured_api
    with TestClient(create_app(settings, ObservedModel())) as api:
        case = seed_incidents(settings.incident_db)
        base = f"/incidents/{case.id}"
        reads = ("/topology", "/incidents", base, f"{base}/action", "/metrics")
        for path in reads:
            assert api.get(path).status_code == 401
            for subject in ("admin-b", "engineer", "owner-1", "tenant"):
                assert api.get(path, headers=headers(subject, roles=["condo_admin"], site_id="alpha")).status_code == 403
        invalid = (headers("admin-a", bad_key=True), headers("admin-a", aud="other-api"),
                   headers("admin-a", iss=ISSUER + "-incorrect"), headers("admin-a", exp=1),
                   headers("admin-a", typ="ID"))
        for header in invalid:
            assert api.get("/topology", headers=header).status_code == 401
        admin = headers("admin-a")
        assert api.get("/topology", headers=admin).status_code == 200
        assert api.get("/me", headers=headers("engineer")).json()["roles"] == ["provider_engineer"]
        detail = api.post(f"{base}/investigate", headers=admin).json()
        assert detail["proposal"]["plan"]["runbook_id"] == "RB02"
        assert {item["id"] for item in detail["evidence"]} == set(case.evidence_ids)
        review = {"plan_hash": detail["approval"]["plan_hash"]}
        for subject in ("admin-b", "engineer", "owner-1"):
            assert api.post(f"{base}/approve", json=review, headers=headers(subject)).status_code == 403

        def finish(_client, ticket):
            store = ApprovalStore(settings.approval_db)
            claim = ClaimRequest(approval_id=ticket.id, incident_id=case.id, actor=ticket.actor,
                                 plan_hash=ticket.plan_hash)
            store.finish(store.claim(claim, RunnerPolicy(settings.lab)), "verified", {})

        monkeypatch.setattr(ActionClient, "submit", finish)
        result = api.post(f"{base}/approve", json=review, headers=admin)
        assert result.json()["status"] == "verified"
        audit = api.get(f"{base}/action", headers=admin).json()["audit"]
        assert [row["event"] for row in audit] == ["pending", "approved", "claimed", "verified"]
        assert {row["actor"] for row in audit} == {Principal(ISSUER, "admin-a").audit_actor}


def test_resident_scope_uses_current_owner_bindings(secured_api):
    settings, directory, headers = secured_api
    with TestClient(create_app(settings)) as api:
        with IncidentStore(settings.incident_db) as store:
            now = datetime.now(timezone.utc).isoformat()
            store.save_evidence(Evidence("resolution-ok", now, "resident", "dns", "dns", "dns-lab",
                                         "healthy", "dns_answer", {}, {}, "resident-dns-udp"))
        owner = headers("owner-1")
        apt = "/apartments/a101"
        response = api.get(f"{apt}/status", headers=owner)
        assert response.json()["status"] == "healthy"
        assert api.get("/me", headers=owner).json()["apartments"] == [response.json()["apartment"]]
        assert response.json()["apartment"]["display_name"] == "Căn 101 · Tầng 1 · Tòa A"
        for subject in ("tenant", "former-owner", "owner-2"):
            assert api.get(f"{apt}/status", headers=headers(subject)).status_code == 404
        other = headers("owner-2") | {"Idempotency-Key": "first-try"}
        payload = {"symptom": "unknown"}
        assert api.post(f"{apt}/tickets", json=payload, headers=other).status_code == 404
        owner |= {"Idempotency-Key": "first-try"}
        assert api.post(f"{apt}/tickets", json={**payload, "apartment_id": "a102"}, headers=owner).status_code == 422
        submitted = api.post(f"{apt}/tickets", json=payload, headers=owner).json()
        assert submitted["apartment_id"] == "a101"
        assert api.post(f"{apt}/tickets", json=payload, headers=owner).json() == submitted
        assert api.post(f"{apt}/tickets", json={**payload, "description": "changed"}, headers=owner).status_code == 409
        ticket = f"{apt}/tickets/{submitted['id']}"
        assert api.get(ticket, headers=other).status_code == 404
        assert api.get(ticket.replace("a101", "a102"), headers=other).status_code == 404
        assert api.patch(ticket, headers=other, json={"description": "forged"}).status_code == 404
        assert api.get(ticket, headers=owner).json() == submitted
        corrected = api.patch(ticket, headers=owner, json={"description": "Đã thử trên điện thoại"}).json()
        assert corrected["details"]["description"] == "Đã thử trên điện thoại"
        directory["owners"].append({"site_id": "alpha", "apartment_id": "a102", "subject": "owner-1"})
        settings.access_directory.write_text(json.dumps(directory), encoding="utf-8")
        assert [apt["id"] for apt in api.get("/me", headers=owner).json()["apartments"]] == ["a101", "a102"]
        assert api.get("/apartments/a102/status", headers=owner).json()["status"] == "missing"
        directory["owners"][0]["revoked"] = True
        settings.access_directory.write_text(json.dumps(directory), encoding="utf-8")
        assert api.get(f"{apt}/status", headers=owner).status_code == 404
        assert api.get(ticket, headers=owner).status_code == 404


def test_legacy_migration_preserves_evidence_and_audit_and_quarantines_unknown_site(secured_api, tmp_path):
    settings, _, headers = secured_api
    original_incidents = tmp_path / "legacy-incidents.sqlite"
    original_approvals = tmp_path / "legacy-approvals.sqlite"
    case = seed_incidents(original_incidents)
    legacy = replace(settings, incident_db=original_incidents, approval_db=original_approvals,
                     oidc=None, operator="lab-operator", token="fixture")
    with TestClient(create_app(legacy, ObservedModel()), headers={"Authorization": "Bearer fixture"}) as old:
        endpoint = f"/incidents/{case.id}"
        pending = old.post(f"{endpoint}/investigate").json()
        old.post(f"{endpoint}/reject", json={"plan_hash": pending["approval"]["plan_hash"]}).raise_for_status()
        original = old.get(endpoint).json()

    with pytest.raises(StorageScopeError, match="Migrate"):
        create_app(replace(settings, incident_db=original_incidents))

    quarantined = tmp_path / "quarantine.sqlite"
    migrate_legacy(original_incidents, quarantined, "incidents")
    with pytest.raises(StorageScopeError, match="quarantined"):
        create_app(replace(settings, incident_db=quarantined))
    with pytest.raises(StorageScopeError, match="quarantined"):
        create_app(replace(legacy, incident_db=quarantined))

    for kind, source, destination in (("incidents", original_incidents, settings.incident_db),
                                      ("approvals", original_approvals, settings.approval_db)):
        migrate_legacy(source, destination, kind, settings.site_id, settings.lab)
        with pytest.raises(FileExistsError):
            migrate_legacy(source, destination, kind, settings.site_id, settings.lab)
    with TestClient(create_app(settings, ObservedModel())) as migrated:
        detail = migrated.get(endpoint, headers=headers("admin-a")).json()
        assert detail == original
    assert ApprovalStore(original_approvals).history(case.id) == original["audit"]
    with pytest.raises(StorageScopeError):
        bind_empty_or_scoped(settings.incident_db, "beta", settings.lab, "incidents")


def test_field_work_links_two_resident_tickets_and_records_verified_restoration(secured_api):
    settings, _, headers = secured_api
    with TestClient(create_app(settings)) as api:
        now = datetime.now(timezone.utc)
        incidents = NetworkIncidentStore(settings.incident_db, settings.site_id, "unmapped")
        observed = TelemetryEvent(id="sample-1", point_id="uplink-1", evidence_id="e-1", observed_at=now,
                                  state="down", provenance="live")
        finding = Finding(scope="floor", scope_id="floor-1", affected_apartments=["a101", "a102"],
                          observations=[observed], hypothesis="floor_path")
        incidents.observe([finding], now, "live")
        [incident] = incidents.active("live")
        paths = []
        for subject, apartment in (("owner-1", "a101"), ("owner-2", "a102")):
            resident_headers = headers(subject) | {"Idempotency-Key": "simulated-interruption"}
            endpoint = f"/apartments/{apartment}/tickets"
            body = {"symptom": "wifi_no_internet", "device_count": 2, "ongoing": True}
            ticket = api.post(endpoint, headers=resident_headers, json=body).json()
            assert ticket["status"] == "checking"
            assert api.post(endpoint, headers=resident_headers, json=body).json() == ticket
            paths.append((f"{endpoint}/{ticket['id']}", resident_headers, ticket["id"]))

        admin = headers("admin-a")
        endpoint = f"/field/incidents/{incident.id}"
        assert api.get(endpoint, headers=headers("engineer")).status_code == 403
        assert api.get(endpoint, headers=headers("admin-b")).status_code == 403
        assert set(api.get(endpoint, headers=admin).json()["ticket_ids"]) == {row[2] for row in paths}
        assert api.post(f"{endpoint}/assign", headers=admin, json={"subject": "engineer"}).status_code == 404
        assert api.post(f"{endpoint}/claim", headers=admin).json()["work"]["state"] == "assigned"
        assert api.post(f"{endpoint}/confirm", headers=admin, json={"note": "Cause"}).status_code == 409
        api.post(f"{endpoint}/observe", headers=admin, json={"note": "Đo uplink ở tủ tầng 1"}).raise_for_status()
        checked = api.post(f"{endpoint}/confirm", headers=admin, json={"note": "Mô-đun uplink lỏng"}).json()
        assert checked["finding"]["confirmed_cause"] == "Mô-đun uplink lỏng"
        verification = {"result": "restored", "method": "probe", "note": "Đã hậu kiểm"}
        assert api.post(f"{endpoint}/verify", headers=admin, json=verification).status_code == 409
        closed = api.post(f"{endpoint}/verify", headers=admin, json={**verification, "method": "field"}).json()
        assert closed["closed_at"] and closed["work"]["state"] == "verified"
        assert [entry["event"] for entry in closed["history"]] == ["claimed", "observation", "confirmed", "restored_field"]
        for path, owner, _ in paths:
            resident = api.get(path, headers=owner).json()
            assert resident["status"] == "restored" and "history" not in resident and "finding" not in resident

        incidents.observe([finding], datetime.now(timezone.utc), "live")
        assert not incidents.active("live")
        next_sample = observed.model_copy(update={"id": "sample-2", "observed_at": datetime.now(timezone.utc)
                                                   + timedelta(seconds=1)})
        incidents.observe([finding.model_copy(update={"observations": [next_sample]})], next_sample.observed_at, "live")
        [recurrence] = incidents.active("live")
        assert recurrence.id != incident.id
        assert api.get(endpoint, headers=admin).json()["closed_at"] == closed["closed_at"]


def test_field_queue_accepts_resident_report_even_with_normal_probe(secured_api):
    settings, _, headers = secured_api
    with TestClient(create_app(settings)) as api:
        with IncidentStore(settings.incident_db) as store:
            store.save_evidence(Evidence("healthy", datetime.now(timezone.utc).isoformat(), "resident", "dns", "dns",
                                         "dns-lab", "healthy", "dns_answer", {}, {}, "resident-dns-udp"))
        owner = headers("owner-1") | {"Idempotency-Key": "report-at-healthy-state"}
        assert api.get("/apartments/a101/status", headers=owner).json()["status"] == "healthy"
        ticket = api.post("/apartments/a101/tickets", headers=owner, json={"symptom": "wifi_missing"}).json()
        assert ticket["status"] == "received"
        admin = headers("admin-a")
        assert api.get("/field/tickets", headers=admin).json() == [ticket]
        case = api.post(f"/field/tickets/{ticket['id']}/claim", headers=admin).json()
        assert case["finding"]["hypothesis"] == "resident_report"
        assert not case["finding"]["observations"]
        [incident] = api.get("/network-incidents", headers=admin).json()
        assert incident["origin"] == "resident_report" and incident["id"] == case["id"]


def test_engineer_publishes_only_reviewed_redacted_knowledge_and_rolls_back(secured_api, tmp_path):
    settings, _, headers = secured_api
    demo = Path(__file__).resolve().parents[1] / "lab" / "inventory-demo.json"
    inventory = Inventory.read(demo, "site-demo").model_copy(update={"site_id": settings.site_id})
    inventory_path = tmp_path / "inventory.json"
    inventory_path.write_text(inventory.model_dump_json(), encoding="utf-8")

    class OfflineModel:
        def decide(self, _context):
            raise OSError("offline fixture")

    with TestClient(create_app(replace(settings, inventory=inventory_path), OfflineModel())) as api:
        now = datetime.now(timezone.utc)
        samples = [TelemetryEvent(id=f"{point}-test", point_id=point, evidence_id=f"{point}-evidence",
                                  observed_at=now, state=state, provenance="live") for point, state in
                   (("collector", "up"), ("guest-gateway", "up"), ("resident-link", "down"))]
        TelemetryStore(settings.incident_db, inventory).append(samples)
        admin = headers("admin-a")
        engineer = headers("engineer")
        owner = headers("owner-1") | {"Idempotency-Key": "anonymous-knowledge"}
        secret = "Chi tiết cư dân riêng A7"
        ticket = api.post("/apartments/a101/tickets", headers=owner,
                          json={"symptom": "wired_no_internet", "description": secret}).json()
        case = api.post(f"/field/tickets/{ticket['id']}/claim", headers=admin).json()
        route = f"/field/incidents/{case['id']}"
        for stage in ("observe", "confirm"):
            api.post(f"{route}/{stage}", headers=admin, json={"note": secret}).raise_for_status()
        api.post(f"{route}/verify", headers=admin,
                 json={"note": secret, "method": "field", "result": "restored",
                       "knowledge": {"cause": "access_path", "operations": ["repair_access_connection"]}}).raise_for_status()
        [candidate] = api.get("/knowledge/cases", headers=engineer).json()
        assert candidate["scope"] == "apartment" and candidate["symptoms"] == ["wired_no_internet"]
        for sensitive in (secret, "owner-1", "a101", ticket["id"], case["id"]):
            assert sensitive not in json.dumps(candidate, ensure_ascii=False)
        release_request = {"version": "v1", "candidate_ids": [candidate["id"]]}
        assert api.post("/knowledge/versions", headers=engineer, json=release_request).status_code == 409
        for forbidden in (admin, owner, headers("admin-b")):
            assert api.post("/knowledge/versions", headers=forbidden, json=release_request).status_code == 403
        api.post(f"/knowledge/cases/{candidate['id']}/approve", headers=engineer,
                 json={"cause": "access_path"}).raise_for_status()
        suggestion = "/diagnostics/a101/suggest?hypothesis=access_path"
        assert api.post(suggestion, headers=admin).json()["knowledge_version"] == "baseline"
        published = api.post("/knowledge/versions", headers=engineer, json=release_request).json()
        before, after = (published["evaluation"][key] for key in ("before", "after"))
        assert before["scope_correct"] == after["scope_correct"] == after["cases"]
        assert before["abstention_correct"] == after["abstention_correct"] == 3
        assert after["false_cable_causes"] == 0 and after["guided_cases"] > before["guided_cases"]
        served = api.post(suggestion, headers=admin).json()
        assert served["knowledge_version"] == "v1" and served["guidance"][0]["cause"] == "access_path"
        assert served["model_status"] == "unavailable"
        api.post("/knowledge/versions/baseline/rollback", headers=engineer).raise_for_status()
        assert api.post(suggestion, headers=admin).json()["knowledge_version"] == "baseline"
