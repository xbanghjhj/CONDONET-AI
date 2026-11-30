import argparse
import json
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from time import sleep

from app.collector import Collector, JsonlEvidence, MONITORED_PROBES
from app.incident_store import IncidentStore
from app.inventory import Inventory
from app.network_diagnosis import NetworkDiagnosis
from app.network_incidents import NetworkIncidentStore
from app.site_storage import bind_empty_or_scoped
from app.telemetry import ContainerlabTelemetry, TelemetryStore
from lab.faults import LabFaults
from lab.policy import require
from lab.topology import HOST_BY_NAME
from scripts.verify_expanded import ExpandedVerifier


class ExpandedFaultChecks:
    def __init__(self, lab: ExpandedVerifier, inventory: Inventory):
        self.lab = lab
        self.inventory = inventory
        self.faults = LabFaults(lab, None)
        self.diagnosis = NetworkDiagnosis(inventory)
        self.first, self.control = lab.floors[:2]
        self.apartment = self.first.apartments[0]

    def poll(self, stamp):
        output = self.lab.output / stamp
        output.mkdir()
        path = output / "incidents.sqlite"
        bind_empty_or_scoped(path, self.inventory.site_id, self.lab.lab, "incidents")
        store = TelemetryStore(path, self.inventory)
        adapter = ContainerlabTelemetry(store)
        incidents = NetworkIncidentStore(path, self.inventory.site_id, self.inventory.revision)
        with IncidentStore(path) as evidence:
            collector = Collector(self.faults.probes, JsonlEvidence(output / "samples", evidence, adapter),
                                  tuple(dict.fromkeys((*MONITORED_PROBES, *adapter.probes))), adapter, incidents)
            collector.poll()
        samples = store.current(datetime.now(timezone.utc), "live")
        findings = self.diagnosis.assess(samples)
        result = {"states": {key: value.state for key, value in samples.items()},
                  "findings": [finding.model_dump(mode="json") for finding in findings],
                  "incidents": [incident.model_dump(mode="json") for incident in incidents.active("live")]}
        (output / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        return store, result

    def healthy(self, label):
        for attempt in range(1, 4):
            store, result = self.poll(f"{label}/attempt-{attempt}")
            if (not result["findings"] and len(result["states"]) == len(self.inventory.points)
                    and all(state == "up" for state in result["states"].values())):
                return store
            sleep(1)
        require(False, "Baseline was not fully healthy after three measured attempts")

    @contextmanager
    def altered(self, node, apply, undo):
        try:
            self.lab.node(node, *apply)
            yield
        finally:
            self.lab.node(node, *undo)

    def expected_finding(self, case, hypothesis, scope, apartments):
        _, result = self.poll(f"{case}/fault")
        matching = [row for row in result["findings"] if row["hypothesis"] == hypothesis]
        require(len(matching) == 1, f"{case}: expected one {hypothesis} finding")
        row = matching[0]
        require(row["scope"] == scope and row["affected_apartments"] == sorted(apartments)
                and row["confirmed_cause"] is None, f"{case}: fault scope differed from ground truth")
        return result

    def wan(self):
        with self.altered("wan", ("supervisorctl", "stop", "wan-http"), ("supervisorctl", "start", "wan-http")):
            result = self.expected_finding("wan", "wan_failure", "building", [apt.id for apt in self.lab.apartments])
            require(result["states"][f"{self.apartment.id}-dns"] == "up", "DNS canary was affected by WAN fixture")

    def uplink(self):
        node, port = (self.first.switch, "eth1") if self.lab.pilot else ("sw", self.first.core_port)
        with self.altered(node, ("ip", "link", "set", "dev", port, "down"), ("ip", "link", "set", "dev", port, "up")):
            result = self.expected_finding("floor-uplink", "floor_path", "floor", [apt.id for apt in self.first.apartments])
            self.assert_control_floor(result)

    def access(self):
        port = self.apartment.port
        fixture = (self.faults.link_down(self.apartment.node, "eth1", gateway=self.apartment.gateway)
                   if self.lab.pilot else self.altered(self.first.switch, ("ip", "link", "set", "dev", port, "down"),
                                                       ("ip", "link", "set", "dev", port, "up")))
        with fixture:
            result = self.expected_finding("apartment-access", "access_path", "apartment", [self.apartment.id])
            require(result["states"][f"{self.first.apartments[1].id}-gateway"] == "up", "Same-floor canary did not pass")

    def switch(self):
        with self.altered(self.first.switch, ("ip", "link", "set", "dev", "br0", "down"),
                          ("ip", "link", "set", "dev", "br0", "up")):
            result = self.expected_finding("floor-switch", "floor_path", "floor", [apt.id for apt in self.first.apartments])
            self.assert_control_floor(result)

    def trunk(self):
        arguments = ("dev", self.first.core_port, "vid", str(self.apartment.vlan))
        with self.altered("sw", ("bridge", "vlan", "del", *arguments), ("bridge", "vlan", "add", *arguments)):
            result = self.expected_finding("trunk-vlan", "gateway_unreachable", "apartment", [self.apartment.id])
            require(result["states"][f"{self.first.switch}-uplink"] == "up", "Trunk carrier changed unexpectedly")

    def dhcp(self):
        with self.faults.inject("04", lambda: None):
            require(not self.lab.ipv4("guest", "eth1"), "Guest kept a lease during the no-lease fixture")
            require(not self.lab.node_json("guest", "ip", "-j", "route", "show", "default"), "Guest retained default route")
            self.faults.probe(f"{self.apartment.id}-gateway-icmp", "healthy")
        self.lab.lease(HOST_BY_NAME["guest"])

    def dns(self):
        with self.faults.inject("01", lambda: None):
            self.expected_finding("dns", "dns_failure", "building", [apt.id for apt in self.lab.apartments])

    def web(self):
        with self.faults.inject("02", lambda: None):
            self.expected_finding("web", "web_failure", "building", [apt.id for apt in self.lab.apartments])

    def impairment(self):
        apt = self.apartment.id
        node = self.apartment.node
        qdiscs = self.lab.node_json(node, "tc", "-j", "qdisc", "show", "dev", "eth1")
        require(all(row["kind"] == "noqueue" for row in qdiscs), "Test node already has a qdisc")
        root = ("dev", "eth1", "root", "handle", "909:")
        undo = ("tc", "qdisc", "del", *root)
        with self.altered(node, ("tc", "qdisc", "add", *root, "netem", "delay", "120ms"), undo):
            sample = self.faults.probe(f"{apt}-gateway-icmp", "healthy")
            require(sample["measurements"]["rtt_seconds"] >= 0.10, "Observed RTT does not show requested delay")
        with self.altered(node, ("tc", "qdisc", "add", *root, "netem", "loss", "100%"), undo):
            sample = self.faults.probe(f"{apt}-gateway-icmp", "failed")
            require(sample["measurements"]["packet_loss_ratio"] == 1, "Observed loss was not 100 percent")

    def stale(self):
        store, _ = self.poll("collector-stale/last-poll")
        sleep(max(point.ttl_seconds for point in self.inventory.points) + 1)
        findings = self.diagnosis.assess(store.current(datetime.now(timezone.utc), "live"))
        require([row.hypothesis for row in findings] == ["monitoring_missing"], "Stale data misclassified as network outage")
        self.faults.probe(f"{self.apartment.id}-wan-http", "healthy")

    def assert_control_floor(self, result):
        require(all(result["states"].get(f"{apt.id}-gateway") == "up" for apt in self.control.apartments),
                "Unaffected floor canaries did not pass")

    def run(self):
        self.lab.check("preflight", self.lab.topology)
        if self.lab.checks[-1]["status"] != "PASS":
            return self.lab.checks
        cases = (("wan", self.wan), ("floor-uplink", self.uplink), ("apartment-access", self.access),
                 ("floor-switch", self.switch), ("trunk-vlan", self.trunk), ("dhcp-no-lease", self.dhcp),
                 ("dns", self.dns), ("web", self.web), ("loss-and-latency", self.impairment),
                 ("collector-stale", self.stale), ("policy-isolation", self.lab.apartment_isolation))
        for case, action in cases:
            (self.lab.output / case / "before").mkdir(parents=True)
            (self.lab.output / case / "after").mkdir()
            if not self.lab.check(f"{case}-before", lambda: self.healthy(f"{case}/before")):
                break
            self.lab.check(case, action)
            if not self.lab.check(f"{case}-after", lambda: self.healthy(f"{case}/after")):
                break
        return self.lab.checks


def main():
    parser = argparse.ArgumentParser(description="Measure controlled faults in a dedicated expanded lab.")
    parser.add_argument("--lab", required=True)
    parser.add_argument("--site", required=True)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    args = parser.parse_args()
    output = args.out_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    inventory = Inventory.read(args.inventory, args.site)
    lab = ExpandedVerifier(args.lab, output)
    results = ExpandedFaultChecks(lab, inventory).run()
    summary = {"lab": args.lab, "revision": inventory.revision, "checks": results}
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0 if len(results) == 34 and all(row["status"] == "PASS" for row in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
