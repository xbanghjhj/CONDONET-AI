from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
import yaml

from app.inventory import Inventory
from app.network_diagnosis import NetworkDiagnosis
from app.telemetry import TelemetryEvent
from lab.expanded import expanded_profile
from lab.expanded_topology import BASE, generate
from lab.faults import LabFaults
from runner.read_tools import ReadOnlyRunner, policy_probes


def test_expanded_topology_keeps_baseline_and_maps_points_to_allowlisted_probes(tmp_path):
    output = tmp_path / "expanded"
    generate("condonet-day10-expanded-test", "test-site", output)
    topology = yaml.safe_load((output / "condonet-expanded.clab.yml").read_text())["topology"]
    original = yaml.safe_load(BASE.read_text())["topology"]
    assert topology["defaults"] == original["defaults"]
    assert topology["links"][:len(original["links"])] == original["links"]
    assert len(topology["nodes"]) == 14 and set(original["nodes"]) <= topology["nodes"].keys()
    revision, floors = expanded_profile()
    inventory = Inventory.read(output / "inventory.json", "test-site")
    assert inventory.revision == revision
    assert {point.runner_probe_id for point in inventory.points if point.runner_probe_id} <= policy_probes().keys()
    for floor in floors:
        assert {apt.id for apt in floor.apartments} == inventory.depends_on(f"{floor.switch}-uplink")


def test_floor_pilot_separates_apartment_ids_from_container_nodes(tmp_path):
    name = "condonet-floor-pilot"
    output = tmp_path / "pilot"
    generate(name, "test-site", output)
    topology = yaml.safe_load((output / "condonet-expanded.clab.yml").read_text())["topology"]
    assert len(topology["nodes"]) == 14 and len(topology["links"]) == 13
    assert [row["endpoints"] for row in topology["links"][-6:]] == [
        ["sw:eth7", "asw-a:eth1"],
        ["asw-a:eth2", "apt-a101:eth1"],
        ["asw-a:eth3", "apt-a102:eth1"],
        ["sw:eth8", "asw-b:eth1"],
        ["asw-b:eth2", "apt-b201:eth1"],
        ["asw-b:eth3", "apt-b202:eth1"],
    ]
    inventory = Inventory.read(output / "inventory.json", "test-site")
    probes = ReadOnlyRunner(name).probes
    mapped = [probes[key] for key in {point.runner_probe_id for point in inventory.points if point.runner_probe_id}]
    assert all(probe.source_node in topology["nodes"] for probe in mapped)
    assert len({probe.labels for probe in mapped}) == len(mapped)
    points = {point.id: point for point in inventory.points}
    access = probes[points["a101-link"].runner_probe_id]
    assert (access.source_node, access.target) == ("asw-a", "eth2")
    assert set(points["a101-link"].control_ids) == {"a102-gateway", "asw-a-uplink"}
    assert probes["a201-dns-udp"].source_node == "apt-b201"
    assert ReadOnlyRunner("condonet-day10-old").probes["a201-dns-udp"].source_node == "a201"


def test_floor_pilot_requires_gateway_controls_for_a_floor_outage(tmp_path):
    output = tmp_path / "pilot"
    generate("condonet-floor-pilot", "test-site", output)
    inventory = Inventory.read(output / "inventory.json", "test-site")
    diagnosis = NetworkDiagnosis(inventory)
    at = datetime.now(timezone.utc)
    samples = {point: TelemetryEvent(id=point, evidence_id=f"raw-{point}", point_id=point,
                                    observed_at=at, state=state, provenance="replay")
               for point, state in {"collector": "up", "asw-a-uplink": "down", "a101-gateway": "down",
                                    "a102-gateway": "down", "a201-gateway": "up", "a202-gateway": "up"}.items()}
    [finding] = diagnosis.assess(samples)
    assert (finding.hypothesis, finding.scope_id, finding.affected_apartments) == (
        "floor_path", "floor-1", ["a101", "a102"])
    assert {row.point_id for row in finding.observations} == samples.keys() - {"collector"}
    missing = samples.pop("a102-gateway")
    [finding] = diagnosis.assess(samples)
    assert (finding.hypothesis, finding.missing_points) == ("insufficient_evidence", ["a102-gateway"])
    samples["a102-gateway"] = missing.model_copy(update={"state": "up"})
    assert diagnosis.assess(samples)[0].hypothesis == "conflicting_measurements"


def test_floor_pilot_access_fixture_restores_static_route_on_interruption():
    verifier = SimpleNamespace(lab="condonet-floor-pilot", node=Mock(), default_route=Mock(),
                               node_json=Mock(return_value=[{"flags": ["UP", "LOWER_UP"]}]))
    fault = LabFaults(verifier, None)
    node, gateway = "apt-a101", "10.61.1.1"
    with pytest.raises(KeyboardInterrupt), fault.link_down(node, "eth1", gateway=gateway):
        raise KeyboardInterrupt
    verifier.default_route.assert_called_once_with(node, gateway, "eth1")
    assert verifier.node.call_args_list == [
        call(node, "ip", "link", "set", "dev", "eth1", "down"),
        call(node, "ip", "link", "set", "dev", "eth1", "up"),
        call(node, "ip", "route", "replace", "default", "via", gateway, "dev", "eth1"),
    ]
