import argparse
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from http.client import HTTPConnection
from pathlib import Path
from secrets import compare_digest
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.agent import OLLAMA_MODEL, OllamaModel
from app.approvals import ApprovalConflict, ApprovalStore, Review
from app.collector import STALE_AFTER
from app.field_work import FieldNote, FieldWorkflow, Verification, WorkAssignment, WorkConflict
from app.identity import AccessDirectory, InvalidAccessToken, OidcVerifier, Principal, SigningKeysUnavailable
from app.incident_store import IncidentStore
from app.incidents import IncidentService
from app.inventory import Inventory
from app.knowledge import CandidateReview, KnowledgeConflict, KnowledgeRepository, ReleaseRequest
from app.metrics import METRICS_ADDRESS
from app.network_diagnosis import Hypothesis, NetworkDiagnosis
from app.network_incidents import NetworkIncident, NetworkIncidentStore
from app.remediation import RemediationService, RunnerUnavailable
from app.resident_tickets import ResidentTicket, ResidentTicketStore, TicketConflict, TicketCorrection, TicketDetails
from app.schemas import PROBE_TIMEOUT, Identifier, known_probes
from app.site_storage import bind_empty_or_scoped, require_legacy_storage
from app.telemetry import TelemetryStore
from lab.expanded import is_floor_pilot
from lab.topology import HOSTS, WAN_ADDRESS
from runner.action_socket import ActionClient
from runner.policy import RunnerPolicy
from runner.probe_socket import ProbeClient


@dataclass(frozen=True)
class ApiSettings:
    approval_db: Path
    action_socket: Path
    operator: str
    token: str
    incident_db: Path | None = None
    probe_socket: Path | None = None
    lab: str = "condonet"
    model: str = OLLAMA_MODEL
    site_id: str | None = None
    access_directory: Path | None = None
    oidc: OidcVerifier | None = None
    inventory: Path | None = None


def apartment_view(apartment):
    return {"id": apartment.id, "site_id": apartment.site_id, "display_name": apartment.display_name}


def measured_status(path, probe_ids):
    with IncidentStore(path) as store:
        observations = [store.latest_probe(probe_id) for probe_id in probe_ids]
    now = datetime.now(timezone.utc)
    current = [(sample.status, observed_at) for sample in observations if sample is not None
               and (observed_at := datetime.fromisoformat(sample.timestamp)).tzinfo is not None
               and 0 <= (now - observed_at).total_seconds() <= STALE_AFTER
               and sample.status in {"healthy", "failed"}]
    if any(status == "failed" for status, _ in current):
        state = "failed"
    elif probe_ids and len(current) == len(probe_ids):
        state = "healthy"
    else:
        state = "missing"
    return {"status": state, "measured_at": max((stamp for _, stamp in current), default=None)}


def inventory_status(inventory, telemetry, apartment_id, after=None):
    path = next((row for row in inventory.apartment_paths if row.apartment_id == apartment_id), None)
    if path is None:
        return {"status": "missing", "measured_at": None}
    assets = {apartment_id, *path.via, *path.services}
    relevant = {point.id for point in inventory.points if point.asset_id in assets and point.signal != "heartbeat"
                and point.probe_apartment_id in {None, apartment_id}}
    samples = telemetry.current(datetime.now(timezone.utc), "live")
    if after is not None:
        samples = {point: event for point, event in samples.items() if event.observed_at > after}
    findings = NetworkDiagnosis(inventory).assess(samples)
    unknown = {"insufficient_evidence", "monitoring_missing", "conflicting_measurements"}
    evidence = [event for point, event in samples.items() if point in relevant and event.state in {"up", "down"}]
    if any(apartment_id in row.affected_apartments and row.hypothesis not in unknown for row in findings):
        state = "failed"
    elif (relevant and len(evidence) == len(relevant) and all(event.state == "up" for event in evidence)
          and not any(row.hypothesis == "monitoring_missing" for row in findings)):
        state = "healthy"
    else:
        state = "missing"
    return {"status": state, "measured_at": max((event.observed_at for event in evidence), default=None)}


def create_app(settings, model=None):
    inventory = None
    telemetry = None
    inventory_probes = {}
    network_incidents = None
    field = None
    tickets = None
    knowledge = None
    if settings.oidc:
        if (settings.token or not settings.site_id or settings.access_directory is None
                or settings.incident_db is None):
            raise ValueError("OIDC mode requires a site, access directory and incident DB")
        AccessDirectory.read(settings.access_directory, settings.oidc.issuer)
        bind_empty_or_scoped(settings.incident_db, settings.site_id, settings.lab, "incidents")
        bind_empty_or_scoped(settings.approval_db, settings.site_id, settings.lab, "approvals")
        if settings.inventory:
            inventory = Inventory.read(settings.inventory, settings.site_id)
            telemetry = TelemetryStore(settings.incident_db, inventory)
            configured_probes = known_probes(is_floor_pilot(settings.lab))
            inventory_probes = {point.runner_probe_id: configured_probes[point.runner_probe_id]
                                for point in inventory.points if point.runner_probe_id in configured_probes}
        revision = inventory.revision if inventory else "unmapped"
        network_incidents = NetworkIncidentStore(settings.incident_db, settings.site_id, revision)
        tickets = ResidentTicketStore(settings.incident_db, settings.site_id)
        knowledge = KnowledgeRepository(settings.incident_db, settings.model)
        field = FieldWorkflow(tickets, revision)
    else:
        if not settings.token or settings.inventory:
            raise ValueError("Configure OIDC or explicitly supply a local laboratory token")
        for path in (settings.incident_db, settings.approval_db):
            if path is not None:
                require_legacy_storage(path)
    app = FastAPI(openapi_url=None)
    approvals = ApprovalStore(settings.approval_db)
    bearer = HTTPBearer(auto_error=False)
    service = None
    model = model or OllamaModel(settings.model)
    if settings.incident_db is not None:
        probes = ProbeClient(settings.probe_socket, PROBE_TIMEOUT) if settings.probe_socket else None
        service = IncidentService(settings.incident_db, approvals, RunnerPolicy(settings.lab), probes, model)
    remediation = RemediationService(approvals, ActionClient(settings.action_socket), service)

    def session(credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        denied = HTTPException(401, "Valid access token required", {"WWW-Authenticate": "Bearer"})
        if credentials is None:
            raise denied
        if settings.oidc:
            try:
                principal = settings.oidc.verify(credentials.credentials)
            except SigningKeysUnavailable as error:
                raise HTTPException(503, "Signing keys are unavailable") from error
            except InvalidAccessToken as error:
                raise denied from error
            try:
                directory = AccessDirectory.read(settings.access_directory, principal.issuer)
            except (OSError, ValueError) as error:
                raise HTTPException(503, "Access directory is unavailable") from error
            return principal, directory
        if not compare_digest(credentials.credentials.encode(), settings.token.encode()):
            raise denied
        return Principal("lab", settings.operator), None

    def actor(access=Depends(session)):
        principal, directory = access
        if directory is None:
            return settings.operator
        if "condo_admin" not in directory.staff_roles(principal, settings.site_id):
            raise HTTPException(403, "Condo administrator scope is required for this site")
        return principal.audit_actor

    def knowledge_actor(access=Depends(session)):
        principal, directory = access
        if directory is None or "provider_engineer" not in directory.staff_roles(principal, settings.site_id):
            raise HTTPException(403, "Engineer scope is required for this site")
        return principal.audit_actor

    def review(incident_id, body, operator, approve):
        try:
            ticket = remediation.review(incident_id, operator, body.plan_hash, approve)
        except ApprovalConflict as error:
            raise HTTPException(409, error.args[0]) from error
        except RunnerUnavailable as error:
            raise HTTPException(503, str(error)) from error
        if ticket is None:
            raise HTTPException(404, "Incident not found")
        return ticket.record()

    @app.post("/incidents/{incident_id}/approve")
    def approve_incident(incident_id: Identifier, body: Review, operator: Annotated[str, Depends(actor)]):
        return review(incident_id, body, operator, True)

    @app.post("/incidents/{incident_id}/reject")
    def reject_incident(incident_id: Identifier, body: Review, operator: Annotated[str, Depends(actor)]):
        return review(incident_id, body, operator, False)

    def incident_service():
        if service is None:
            raise HTTPException(503, "Incident database is unavailable")
        return service

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/me")
    def me(access=Depends(session)):
        principal, directory = access
        if directory is None:
            return {"roles": ["condo_admin"], "site_id": None, "apartments": []}
        apartments = directory.assigned_apartments(principal, settings.site_id)
        roles = directory.staff_roles(principal, settings.site_id)
        if apartments:
            roles.add("resident")
        return {"site_id": settings.site_id, "roles": sorted(roles),
                "apartments": [apartment_view(apartment) for apartment in apartments]}

    def apartment_scope(apartment_id: Identifier, access=Depends(session)):
        principal, directory = access
        apartments = directory.assigned_apartments(principal, settings.site_id) if directory else []
        apartment = next((apt for apt in apartments if apt.id == apartment_id), None)
        if apartment is None:
            raise HTTPException(404, "Apartment is not assigned to this account")
        return apartment, principal.audit_actor

    @app.get("/apartments/{apartment_id}/status")
    def apartment_status(scope=Depends(apartment_scope)):
        apartment, _ = scope
        status = (inventory_status(inventory, telemetry, apartment.id) if inventory else
                  measured_status(settings.incident_db, apartment.probe_ids))
        return {"apartment": apartment_view(apartment), **status}

    @app.post("/apartments/{apartment_id}/tickets")
    def submit_ticket(body: TicketDetails, request_id: Annotated[Identifier, Header(alias="Idempotency-Key")],
                      scope=Depends(apartment_scope)) -> ResidentTicket:
        apartment, account = scope
        try:
            return tickets.submit(apartment.id, account, request_id, body)
        except TicketConflict as error:
            raise HTTPException(409, str(error)) from error

    @app.get("/apartments/{apartment_id}/tickets")
    def list_tickets(scope=Depends(apartment_scope)) -> list[ResidentTicket]:
        apartment, account = scope
        return tickets.list(apartment.id, account)

    @app.get("/apartments/{apartment_id}/tickets/{ticket_id}")
    def read_ticket(ticket_id: Identifier, scope=Depends(apartment_scope)) -> ResidentTicket:
        apartment, account = scope
        ticket = tickets.get(apartment.id, account, ticket_id)
        if ticket is None:
            raise HTTPException(404, "Ticket not found")
        return ticket

    @app.patch("/apartments/{apartment_id}/tickets/{ticket_id}")
    def correct_ticket(ticket_id: Identifier, body: TicketCorrection,
                       scope=Depends(apartment_scope)) -> ResidentTicket:
        apartment, account = scope
        try:
            ticket = tickets.correct(apartment.id, account, ticket_id, body)
        except TicketConflict as error:
            raise HTTPException(409, str(error)) from error
        if ticket is None:
            raise HTTPException(404, "Ticket not found")
        return ticket

    @app.get("/topology", dependencies=[Depends(actor)])
    def topology():
        result = {"lab": settings.lab, "hosts": [asdict(host) | {"gateway": host.gateway} for host in HOSTS],
                  "wan": WAN_ADDRESS}
        if inventory is not None:
            result["inventory"] = inventory.model_dump(exclude={"sources"})
            result["inventory"]["sources"] = [{"id": source.id, "kind": source.kind} for source in inventory.sources]
        return result

    @app.get("/diagnostics", dependencies=[Depends(actor)])
    def diagnostics():
        if telemetry is None:
            raise HTTPException(503, "Inventory telemetry is unavailable")
        now = datetime.now(timezone.utc)
        latest = telemetry.latest(now, "live")
        samples = {key: event for key, event in latest.items() if telemetry.is_fresh(event, now)}

        def sample_view(event):
            point = telemetry.points[event.point_id]
            probe = inventory_probes.get(point.runner_probe_id)
            return {**event.model_dump(), "source_id": point.source_id, "probe_id": point.runner_probe_id,
                    "source_node": probe.source_node if probe else None, "target": probe.target if probe else None,
                    "age_seconds": round((now - event.observed_at).total_seconds(), 3),
                    "ttl_seconds": point.ttl_seconds,
                    "freshness": "fresh" if event.point_id in samples else "stale"}

        return {"revision": inventory.revision, "observed_at": now,
                "samples": [sample_view(event) for event in samples.values()],
                "stale_samples": [sample_view(event) for key, event in latest.items() if key not in samples],
                "findings": NetworkDiagnosis(inventory).assess(samples)}

    @app.get("/diagnostics/evidence/{evidence_id}", dependencies=[Depends(actor)])
    def diagnostic_evidence(evidence_id: Identifier):
        if telemetry is None:
            raise HTTPException(503, "Inventory telemetry is unavailable")
        with IncidentStore(settings.incident_db) as store:
            evidence = store.get_evidence(evidence_id)
        if evidence is None or evidence.probe_id not in inventory_probes:
            raise HTTPException(404, "No probe evidence for this inventory")
        return evidence

    @app.get("/network-incidents", dependencies=[Depends(actor)])
    def active_network_incidents() -> list[NetworkIncident]:
        if network_incidents is None:
            raise HTTPException(503, "Inventory telemetry is unavailable")
        return network_incidents.active("live")

    def field_service():
        if field is None:
            raise HTTPException(503, "Field workflow is unavailable")
        return field

    def field_result(operation, *args):
        try:
            result = operation(*args)
        except WorkConflict as error:
            raise HTTPException(409, str(error)) from error
        if result is None:
            raise HTTPException(404, "Field record not found")
        return result

    @app.get("/field/tickets", dependencies=[Depends(actor)])
    def field_queue() -> list[ResidentTicket]:
        return field_service().queue()

    @app.post("/field/tickets/{ticket_id}/claim")
    def claim_ticket(ticket_id: Identifier, operator: Annotated[str, Depends(actor)]):
        return field_result(field_service().claim_ticket, ticket_id, operator)

    @app.get("/field/incidents/{incident_id}", dependencies=[Depends(actor)])
    def field_incident(incident_id: Identifier):
        return field_result(field_service().get, incident_id)

    @app.post("/field/incidents/{incident_id}/claim")
    def claim_field_incident(incident_id: Identifier, operator: Annotated[str, Depends(actor)]):
        return field_result(field_service().assign_incident, incident_id, operator)

    @app.post("/field/incidents/{incident_id}/assign")
    def assign_incident(incident_id: Identifier, body: WorkAssignment,
                        operator: Annotated[str, Depends(actor)], access=Depends(session)):
        principal, directory = access
        assignee = Principal(principal.issuer, body.subject)
        if directory is None or "condo_admin" not in directory.staff_roles(assignee, settings.site_id):
            raise HTTPException(404, "No active administrator assignment for this site")
        return field_result(field_service().assign_incident, incident_id, operator, assignee.audit_actor)

    @app.post("/field/incidents/{incident_id}/observe")
    def observe_field(incident_id: Identifier, body: FieldNote, operator: Annotated[str, Depends(actor)]):
        return field_result(field_service().update, incident_id, operator, "observation", body, None)

    @app.post("/field/incidents/{incident_id}/confirm")
    def confirm_cause(incident_id: Identifier, body: FieldNote, operator: Annotated[str, Depends(actor)]):
        return field_result(field_service().update, incident_id, operator, "confirmed", body, None)

    @app.post("/field/incidents/{incident_id}/verify")
    def verify_field(incident_id: Identifier, body: Verification, operator: Annotated[str, Depends(actor)]):
        def fresh_healthy(apartments, confirmed_at):
            return bool(telemetry and apartments) and all(inventory_status(
                inventory, telemetry, apartment_id, datetime.fromisoformat(confirmed_at))["status"] == "healthy"
                for apartment_id in apartments)
        return field_result(field_service().update, incident_id, operator, "verification", body, fresh_healthy)

    @app.post("/diagnostics/{scope_id}/suggest", dependencies=[Depends(actor)])
    def suggest_check(scope_id: Identifier, hypothesis: Hypothesis):
        finding = next((row for row in diagnostics()["findings"]
                        if (row.scope_id, row.hypothesis) == (scope_id, hypothesis)), None)
        if finding is None:
            raise HTTPException(404, "No current finding for this scope")
        version = knowledge.active()
        cards = [card for card in version["cards"]
                 if (card["scope"], card["hypothesis"]) == (finding.scope, finding.hypothesis)]
        return {**NetworkDiagnosis(inventory).suggest(finding, model),
                "knowledge_version": version["version"], "guidance": cards}

    def knowledge_result(operation, *args):
        try:
            result = operation(*args)
        except KnowledgeConflict as error:
            raise HTTPException(409, str(error)) from error
        if result is None:
            raise HTTPException(404, "Knowledge record not found")
        return result

    @app.get("/knowledge/cases", dependencies=[Depends(knowledge_actor)])
    def knowledge_cases():
        return knowledge.cases()

    @app.post("/knowledge/cases/{case_id}/approve")
    def approve_knowledge(case_id: Identifier, body: CandidateReview,
                          engineer: Annotated[str, Depends(knowledge_actor)]):
        return knowledge_result(knowledge.approve, case_id, body.cause, engineer)

    @app.get("/knowledge/versions", dependencies=[Depends(knowledge_actor)])
    def versions():
        return knowledge.versions()

    @app.post("/knowledge/versions")
    def release_knowledge(body: ReleaseRequest, engineer: Annotated[str, Depends(knowledge_actor)]):
        return knowledge_result(knowledge.publish, body, engineer)

    @app.post("/knowledge/versions/{version}/rollback")
    def rollback_knowledge(version: Identifier, engineer: Annotated[str, Depends(knowledge_actor)]):
        return knowledge_result(knowledge.rollback, version, engineer)

    @app.get("/incidents", dependencies=[Depends(actor)])
    def incidents():
        return incident_service().list()

    @app.get("/incidents/{incident_id}", dependencies=[Depends(actor)])
    def incident_detail(incident_id: Identifier):
        detail = incident_service().detail(incident_id)
        if detail is None:
            raise HTTPException(404, "Incident not found")
        return detail

    @app.post("/incidents/{incident_id}/investigate")
    def investigate(incident_id: Identifier, operator: Annotated[str, Depends(actor)]):
        detail = incident_service().investigate(incident_id, operator)
        if detail is None:
            raise HTTPException(404, "Incident not found")
        return detail

    @app.get("/incidents/{incident_id}/action", dependencies=[Depends(actor)])
    def action_status(incident_id: Identifier):
        detail = incident_detail(incident_id)
        return {"approval": detail["approval"], "audit": detail["audit"]}

    @app.get("/metrics", dependencies=[Depends(actor)])
    def metrics():
        connection = HTTPConnection(*METRICS_ADDRESS, timeout=2)
        try:
            connection.request("GET", "/metrics")
            response = connection.getresponse()
            if response.status != 200:
                raise HTTPException(503, "Collector metrics are unavailable")
            return Response(response.read(), headers={"Content-Type": response.getheader("Content-Type")})
        except OSError:
            raise HTTPException(503, "Collector metrics are unavailable") from None
        finally:
            connection.close()

    return app


def main():
    import uvicorn

    parser = argparse.ArgumentParser(description="Serve local CondoNet operator endpoints.")
    parser.add_argument("--approval-db", required=True, type=Path)
    parser.add_argument("--action-socket", required=True, type=Path)
    parser.add_argument("--operator", default="lab-operator")
    parser.add_argument("--legacy-lab-token", action="store_true")
    parser.add_argument("--site-id")
    parser.add_argument("--access-directory", type=Path)
    parser.add_argument("--inventory", type=Path)
    parser.add_argument("--oidc-issuer")
    parser.add_argument("--oidc-audience")
    parser.add_argument("--oidc-jwks-url")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--incident-db", type=Path)
    parser.add_argument("--probe-socket", type=Path)
    parser.add_argument("--lab", default="condonet")
    parser.add_argument("--model", default=OLLAMA_MODEL)
    args = parser.parse_args()
    privileges = Path("/proc/self/status").read_text()
    if (os.geteuid() == 0 or "\nNoNewPrivs:\t1\n" not in privileges
            or os.access("/var/run/docker.sock", os.W_OK)):
        parser.error("Run the API as a non-Docker user with setpriv --no-new-privs")
    oidc = (args.oidc_issuer, args.oidc_audience, args.oidc_jwks_url)
    if args.legacy_lab_token:
        if any(oidc) or args.site_id or args.access_directory or args.inventory or not args.lab.startswith("condonet"):
            parser.error("Legacy lab token is only available for isolated CondoNet lab compatibility")
    elif not all(oidc):
        parser.error("Supply issuer, API audience and JWKS URL for OIDC mode")
    try:
        settings = ApiSettings(args.approval_db, args.action_socket, args.operator,
                               os.environ.get("CONDONET_OPERATOR_TOKEN", "") if args.legacy_lab_token else "",
                               args.incident_db, args.probe_socket, args.lab, args.model, args.site_id,
                               args.access_directory, None if args.legacy_lab_token else OidcVerifier(*oidc),
                               args.inventory)
        app = create_app(settings)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    uvicorn.run(app, host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
