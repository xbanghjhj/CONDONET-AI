import json
from collections import defaultdict
from collections.abc import Iterable
from typing import Literal

from pydantic import Field

from app.inventory import Inventory, MeasurementPoint
from app.schemas import Contract
from app.telemetry import TelemetryEvent


Hypothesis = Literal["monitoring_missing", "conflicting_measurements", "port_disabled", "access_path",
                     "floor_path", "shared_path", "gateway_unreachable", "route_unavailable", "dns_failure", "web_failure",
                     "wan_failure", "insufficient_evidence", "resident_report"]
Scope = Literal["site", "building", "floor", "apartment"]


class Finding(Contract):
    scope: Scope
    scope_id: str
    affected_apartments: list[str]
    observations: list[TelemetryEvent]
    hypothesis: Hypothesis
    confirmed_cause: str | None = None
    missing_points: list[str] = Field(default_factory=list)


class NetworkDiagnosis:
    def __init__(self, inventory: Inventory):
        self.inventory = inventory

    def scope(self, signal, asset_id, apartments) -> tuple[Scope, str]:
        if len(apartments) == 1 and signal not in {"uplink", "device", "wan"}:
            return "apartment", next(iter(apartments))
        if signal in {"uplink", "device"}:
            floor = self.inventory.ancestor(asset_id, "floor")
            if floor:
                return "floor", floor
        building = self.inventory.ancestor(asset_id, "building")
        return ("building", building) if building else ("site", self.inventory.site_id)

    def assess(self, samples: dict[str, TelemetryEvent]) -> list[Finding]:
        points = {point.id: point for point in self.inventory.points}
        heartbeat_points = [point for point in points.values() if point.signal == "heartbeat"]
        heartbeat = [samples[point.id] for point in heartbeat_points if point.id in samples]
        if (heartbeat_points and not any(row.state == "up" for row in heartbeat)) or not samples:
            return [Finding(scope="site", scope_id=self.inventory.site_id, affected_apartments=[],
                            observations=heartbeat, hypothesis="monitoring_missing",
                            missing_points=[point.id for point in heartbeat_points if point.id not in samples])]

        observations = defaultdict(list)
        for point in points.values():
            event = samples.get(point.id)
            if point.signal == "heartbeat" or event is None or event.state == "missing":
                continue
            if point.signal in {"dns", "web", "wan"} and event.state == "down" and any(
                    control not in samples or samples[control].state != "up" for control in point.control_ids):
                continue
            observations[point.asset_id, point.signal].append(event)
        if not observations:
            return [Finding(scope="site", scope_id=self.inventory.site_id, affected_apartments=[],
                            observations=heartbeat, hypothesis="monitoring_missing")]

        findings = {}

        def record(point: MeasurementPoint, hypothesis: Hypothesis, events: Iterable[TelemetryEvent], missing=()):
            impacted = self.inventory.depends_on(point.asset_id)
            scope, scope_id = self.scope(point.signal, point.asset_id, impacted)
            key = (scope, scope_id, hypothesis)
            finding = findings.get(key)
            if finding:
                impacted.update(finding.affected_apartments)
                events = [*finding.observations, *events]
                missing = [*finding.missing_points, *missing]
            unique = {event.id: event for event in events}
            findings[key] = Finding(scope=scope, scope_id=scope_id, affected_apartments=sorted(impacted),
                                    observations=sorted(unique.values(), key=lambda row: (row.observed_at, row.id)),
                                    hypothesis=hypothesis, missing_points=sorted(set(missing)))

        services = {"gateway": "gateway_unreachable", "route": "route_unavailable", "dns": "dns_failure",
                    "web": "web_failure", "wan": "wan_failure"}
        contradictions = {key for key, evidence in observations.items()
                          if {event.state for event in evidence} >= {"up", "down"}}
        down = {key for key, evidence in observations.items() if any(event.state == "down" for event in evidence)}

        def healthy_controls(evidence):
            controls = {control for event in evidence for control in points[event.point_id].control_ids}
            healthy = [samples[control] for control in sorted(controls) if control in samples
                       and samples[control].state == "up"
                       and (points[control].asset_id, points[control].signal) not in contradictions]
            return controls, healthy

        for key in sorted(contradictions):
            evidence = observations[key]
            record(points[evidence[0].point_id], "conflicting_measurements", evidence)

        shared_fault_apartments = set()
        for asset_id, signal in sorted(down - contradictions):
            if signal not in {"device", "uplink"}:
                continue
            evidence = observations[asset_id, signal]
            point = points[evidence[0].point_id]
            impacted = self.inventory.depends_on(asset_id)
            shared_fault_apartments.update(impacted)
            scope, _ = self.scope(signal, asset_id, impacted)
            controls, healthy = healthy_controls(evidence)
            required_down = {control for event in evidence for control in points[event.point_id].down_control_ids}
            corroborating = [samples[key] for key in sorted(required_down) if key in samples
                             and samples[key].state in {"up", "down"}]
            missing = (controls - {event.point_id for event in healthy}
                       | required_down - {event.point_id for event in corroborating})
            hypothesis = "floor_path" if scope == "floor" else "shared_path"
            if required_down and any(event.state == "up" for event in corroborating):
                hypothesis = "conflicting_measurements"
            elif required_down and missing:
                hypothesis = "insufficient_evidence"
            record(point, hypothesis, [*evidence, *healthy, *corroborating], missing)

        local_fault_apartments = set(shared_fault_apartments)
        for asset_id, signal in sorted(down - contradictions):
            evidence = observations[asset_id, signal]
            point = points[evidence[0].point_id]
            if signal == "port_admin":
                local_fault_apartments.update(self.inventory.depends_on(asset_id))
                record(point, "port_disabled", evidence)
            elif signal == "carrier":
                if ((asset_id, "port_admin") in down
                        or self.inventory.depends_on(asset_id) & shared_fault_apartments):
                    continue
                controls, healthy = healthy_controls(evidence)
                local_fault_apartments.update(self.inventory.depends_on(asset_id))
                record(point, "access_path" if controls and len(healthy) == len(controls)
                       else "insufficient_evidence", [*evidence, *healthy],
                       controls - {event.point_id for event in healthy})

        for asset_id, signal in sorted(down - contradictions):
            if signal not in services:
                continue
            evidence = observations[asset_id, signal]
            point = points[evidence[0].point_id]
            impacted = self.inventory.depends_on(asset_id)
            controls, healthy = healthy_controls(evidence)
            if (impacted and impacted <= local_fault_apartments) or len(controls) != len(healthy):
                continue
            record(point, services[signal], [*evidence, *healthy])
        return list(findings.values())

    def suggest(self, finding: Finding, model) -> dict:
        points = {point.id: point for point in self.inventory.points}
        evidence = {observation.point_id: observation for observation in finding.observations}
        eligible = {*evidence, *finding.missing_points}
        checks = sorted({points[point].runner_probe_id for point in eligible if points[point].runner_probe_id})
        context = {
            "incident": {"scope": finding.scope, "scope_id": finding.scope_id,
                         "hypothesis": finding.hypothesis, "missing_points": finding.missing_points},
            "observations": [{"probe": points[row.point_id].signal, "status": row.state, "reason": row.evidence_id}
                             for row in finding.observations],
            "options": {key: {"status": "investigate", "hypothesis": finding.hypothesis,
                              "next_tool": {"probe_id": key}} for key in checks},
        }
        choice = None
        model_status = "no_read_check"
        if checks:
            try:
                selected = json.loads(model.decide(context))
                candidate = selected["next_tool"]["probe_id"]
                if selected != context["options"].get(candidate):
                    raise ValueError("Unexpected diagnostic selection")
                choice = candidate
                model_status = "selected"
            except (OSError, ValueError, KeyError, TypeError):
                model_status = "unavailable"
        return {"scope_id": finding.scope_id, "hypothesis": finding.hypothesis, "read_only_probe": choice,
                "allowed_read_only_probes": checks, "evidence_ids": [row.id for row in finding.observations],
                "raw_evidence_ids": sorted({row.evidence_id for row in finding.observations}),
                "missing_points": finding.missing_points, "model_status": model_status}
