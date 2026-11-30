import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.inventory import Asset, ApartmentPath, Inventory, MeasurementPoint, Source
from app.network_diagnosis import NetworkDiagnosis
from app.network_incidents import NetworkIncidentStore
from app.telemetry import ContainerlabTelemetry, TelemetryEvent, TelemetryStore


BASE = Path(__file__).resolve().parents[1] / "lab/inventory-demo.json"
NOW = datetime(2026, 11, 29, 9, tzinfo=timezone.utc)


@pytest.fixture
def inventory():
    base = Inventory.read(BASE, "site-demo")
    extra_assets = [
        Asset(id="a102", kind="apartment", label="Căn 102", parent_id="floor-a1"),
        Asset(id="floor-a2", kind="floor", label="Tầng 2", parent_id="building-a"),
        Asset(id="a201", kind="apartment", label="Căn 201", parent_id="floor-a2"),
        Asset(id="a202", kind="apartment", label="Căn 202", parent_id="floor-a2"),
        Asset(id="uplink-a1", kind="port", label="Uplink tầng 1", parent_id="switch-a"),
        Asset(id="switch-a2", kind="switch", label="Switch tầng 2", parent_id="floor-a2"),
    ]
    paths = [base.apartment_paths[0].model_copy(update={"via": [
        *base.apartment_paths[0].via[:-2], "uplink-a1", *base.apartment_paths[0].via[-2:]]}),
        ApartmentPath(apartment_id="a102", via=["switch-a", "uplink-a1", "gateway-a", "isp-a"]),
        ApartmentPath(apartment_id="a201", via=["switch-a2", "gateway-a", "isp-a"]),
        ApartmentPath(apartment_id="a202", via=["switch-a2", "gateway-a", "isp-a"])]
    more_points = [
        MeasurementPoint(id="uplink-first-floor", asset_id="uplink-a1", signal="uplink", source_id="replay"),
        MeasurementPoint(id="switch-first-floor", asset_id="switch-a", signal="device", source_id="replay"),
        MeasurementPoint(id="switch-second-floor", asset_id="switch-a2", signal="device", source_id="replay"),
        MeasurementPoint(id="carrier-control", asset_id="resident-adapter", signal="carrier", source_id="replay"),
    ]
    return Inventory(site_id=base.site_id, revision="fixture-1", assets=[*base.assets, *extra_assets],
                     apartment_paths=paths, sources=[*base.sources, Source(id="replay", kind="replay")],
                     points=[*base.points, *more_points])


def replay(point_id, state, age=0, key=None):
    identifier = key or f"{point_id}-{state}-{age}"
    return TelemetryEvent(id=identifier, point_id=point_id, evidence_id=f"e-{identifier}",
                          observed_at=NOW - timedelta(seconds=age), state=state, provenance="replay")


@pytest.mark.parametrize(("bad_points", "hypothesis", "scope", "apartments"), [
    (("resident-link",), "access_path", "apartment", ["a101"]),
    (("uplink-first-floor",), "floor_path", "floor", ["a101", "a102"]),
    (("switch-first-floor",), "floor_path", "floor", ["a101", "a102"]),
    (("uplink-first-floor", "switch-first-floor"), "floor_path", "floor", ["a101", "a102"]),
    (("wan-a101",), "wan_failure", "building", ["a101", "a102", "a201", "a202"]),
    (("dns-a101",), "dns_failure", "apartment", ["a101"]),
    (("web-a101",), "web_failure", "apartment", ["a101"]),
    (("resident-admin", "resident-link"), "port_disabled", "apartment", ["a101"]),
])
def test_independent_failures_find_their_grounded_scope(inventory, bad_points, hypothesis, scope, apartments):
    measurements = [replay(point, "up") for point in ("collector", "guest-gateway", "switch-second-floor",
                                                       "gateway-a101", "route-a101")]
    if "resident-link" not in bad_points:
        measurements.append(replay("resident-link", "up"))
    measurements += [replay(point, "down") for point in bad_points]
    [finding] = NetworkDiagnosis(inventory).assess({event.point_id: event for event in measurements})
    assert (finding.hypothesis, finding.scope, finding.affected_apartments) == (hypothesis, scope, apartments)
    assert finding.confirmed_cause is None
    assert {event.evidence_id for event in finding.observations} <= {event.evidence_id for event in measurements}
    assert {event.point_id for event in finding.observations} >= set(bad_points) - {"resident-link"}
    if hypothesis == "access_path":
        assert {event.point_id for event in finding.observations} == {"resident-link", "guest-gateway"}


def test_local_access_outage_does_not_get_mistaken_for_wan_failure(inventory):
    samples = [replay(point, "down") for point in ("resident-link", "gateway-a101", "wan-a101")]
    samples += [replay(point, "up") for point in ("collector", "guest-gateway")]
    [finding] = NetworkDiagnosis(inventory).assess({event.point_id: event for event in samples})
    assert finding.hypothesis == "access_path" and finding.affected_apartments == ["a101"]


def test_gateway_recovery_during_poll_does_not_get_mistaken_for_dns_and_web_faults(inventory):
    samples = [replay(point, "up") for point in ("collector", "guest-gateway", "gateway-a101")]
    samples += [replay(point, "down") for point in ("dns-a101", "web-a101")]
    assert not NetworkDiagnosis(inventory).assess({event.point_id: event for event in samples})


def test_route_loss_prevents_misattributing_service_and_wan_failures(inventory):
    samples = [replay(point, "up") for point in ("collector", "guest-gateway", "gateway-a101", "resident-link")]
    samples += [replay(point, "down") for point in ("route-a101", "dns-a101", "web-a101", "wan-a101")]
    [finding] = NetworkDiagnosis(inventory).assess({event.point_id: event for event in samples})
    assert finding.hypothesis == "route_unavailable" and finding.affected_apartments == ["a101"]


def test_missing_conflicting_stale_and_expected_denials(inventory, tmp_path):
    store = TelemetryStore(tmp_path / "observations.sqlite", inventory)
    detector = NetworkDiagnosis(inventory)
    link = replay("resident-link", "down")
    heartbeat = replay("collector", "up", age=30)
    assert store.append([heartbeat, link, link]) == 2
    assert store.append([replay("resident-link", "up", age=10)]) == 1
    current = store.current(NOW, "replay")
    assert current == {"resident-link": link}
    assert not store.current(NOW, "live")
    assert [result.hypothesis for result in detector.assess(current)] == ["monitoring_missing"]
    assert store.append([replay("collector", "up"), replay("wan-a101", "expected_deny")]) == 2
    current = store.current(NOW, "replay")
    [incomplete] = detector.assess(current)
    assert incomplete.hypothesis == "insufficient_evidence" and incomplete.confirmed_cause is None
    assert incomplete.missing_points == ["guest-gateway"]
    assert store.append([replay("carrier-control", "up")]) == 1
    current = store.current(NOW, "replay")
    [conflict] = detector.assess(current)
    assert conflict.hypothesis == "conflicting_measurements" and conflict.confirmed_cause is None
    assert len(conflict.observations) == 2
    with pytest.raises(ValueError, match="provenance"):
        store.append([replay("carrier-control", "up").model_copy(update={"provenance": "live"})])


def test_containerlab_adapter_reads_link_flags_and_preserves_evidence_id(tmp_path):
    inventory = Inventory.read(BASE, "site-demo")
    store = TelemetryStore(tmp_path / "observations.sqlite", inventory)
    adapter = ContainerlabTelemetry(store)
    sample = {"id": "lab-raw-record", "probe_id": "resident-interface", "probe": "interface",
              "status": "healthy", "timestamp": NOW.isoformat(), "evidence": {"up": True, "operstate": "DOWN"}}
    adapter.record_probe(sample)
    adapter.record_probe(sample)
    current = store.current(NOW, "live")
    assert current["resident-admin"].state == "up"
    assert current["resident-link"].state == "down"
    assert all(event.evidence_id == sample["id"] and event.provenance == "live" for event in current.values())


def test_model_can_choose_a_read_only_probe_and_missing_model_keeps_evidence(inventory):
    samples = {sample.point_id: sample for sample in (replay("collector", "up"), replay("resident-link", "down"))}
    detector = NetworkDiagnosis(inventory)
    [finding] = detector.assess(samples)

    class Model:
        def decide(self, context):
            return json.dumps(context["options"]["guest-gateway-icmp"])

    class Offline:
        def decide(self, _context):
            raise OSError("model offline")

    suggested = detector.suggest(finding, Model())
    assert suggested["read_only_probe"] == "guest-gateway-icmp"
    assert suggested["evidence_ids"] == [samples["resident-link"].id]
    unavailable = detector.suggest(finding, Offline())
    assert unavailable["read_only_probe"] is None
    assert unavailable["evidence_ids"] == suggested["evidence_ids"]
    assert unavailable["missing_points"] == ["guest-gateway"]


def test_floor_incident_deduplicates_switch_and_uplink_and_preserves_scope(inventory, tmp_path):
    store = NetworkIncidentStore(tmp_path / "incidents.sqlite", inventory.site_id, inventory.revision)
    detector = NetworkDiagnosis(inventory)
    start = [replay("collector", "up"), replay("uplink-first-floor", "down")]
    store.observe(detector.assess({item.point_id: item for item in start}), NOW, "replay")
    [first] = store.active("replay")
    next_poll = [*start, replay("switch-first-floor", "down"), replay("switch-second-floor", "up")]
    store.observe(detector.assess({item.point_id: item for item in next_poll}), NOW + timedelta(seconds=10), "replay")
    [updated] = store.active("replay")
    assert updated.id == first.id and updated.opened_at == first.opened_at
    assert updated.last_seen_at > updated.opened_at
    assert updated.finding.affected_apartments == ["a101", "a102"]
    assert {item.point_id for item in updated.finding.observations} == {"switch-first-floor", "uplink-first-floor"}
    assert not store.active("live")
