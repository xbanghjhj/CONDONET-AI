import argparse
import json
import os
import shlex
import signal
import sys
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from app.inventory import Inventory
from lab.expanded import is_floor_pilot
from lab.faults import LabFaults
from lab.policy import CheckFailed, require
from lab.topology import DNS_ADDRESS
from runner.read_tools import ReadOnlyRunner
from scripts.evaluation_runtime import EvaluationRuntime, free_port, wait_for
from scripts.evidence_store import write_json
from scripts.verify_expanded import ExpandedVerifier


def now() -> datetime:
    return datetime.now(timezone.utc)


def stamp(value: str) -> datetime:
    return datetime.fromisoformat(value)


@contextmanager
def pilot_oidc():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    jwks = json.dumps({"keys": [public_key | {"kid": "pilot", "use": "sig", "alg": "RS256"}]}).encode()

    class Keys(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/jwks":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(jwks)))
            self.end_headers()
            self.wfile.write(jwks)

    with HTTPServer(("127.0.0.1", 0), Keys) as server:
        issuer = f"http://127.0.0.1:{server.server_port}"
        issued = now()
        token = jwt.encode({"iss": issuer, "sub": "pilot-auditor", "aud": "condonet-pilot",
                            "iat": issued, "exp": issued + timedelta(minutes=15)},
                           key, algorithm="RS256", headers={"kid": "pilot", "typ": "at+jwt"})
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield issuer, token
        finally:
            server.shutdown()
            thread.join()


def render_incident(client):
    from ui.app import render, show_topology
    from ui.portal import administration

    administration(client, render, show_topology)


class PilotChecks:
    def __init__(self, lab: ExpandedVerifier, inventory_path: Path, site: str, output: Path):
        require(lab.pilot, "Use a dedicated floor pilot lab")
        self.lab = lab
        self.output = output
        self.inventory_path = inventory_path
        self.inventory = Inventory.read(inventory_path, site)
        self.faults = LabFaults(lab, None)
        self.probes = ReadOnlyRunner(lab.lab)
        self.first, self.second = lab.floors
        self.apartment, self.sibling = self.first.apartments
        self.results = []
        self.runtime = EvaluationRuntime(lab.lab, output)

    def record_command(self, argv) -> None:
        with (self.output / "commands.log").open("a", encoding="utf-8") as log:
            log.write(f"$ {shlex.join(argv)}\n")

    def serve(self, name, argv, ready):
        self.record_command(argv)
        return self.runtime.serve(name, argv, ready)

    @contextmanager
    def services(self):
        runtime = self.runtime
        with ExitStack() as stack:
            stack.enter_context(runtime.client)
            issuer, token = stack.enter_context(pilot_oidc())
            runtime.client.headers["Authorization"] = f"Bearer {token}"
            access = self.output / "access.json"
            write_json(access, {"issuer": issuer, "apartments": [], "owners": [], "staff": [
                {"site_id": self.inventory.site_id, "subject": "pilot-auditor", "role": "condo_admin"}]})
            socket = str(runtime.probe_socket)
            stack.enter_context(self.serve("probe", (
                sys.executable, "-m", "runner.probe_socket", "--lab", self.lab.lab, "--socket", socket,
                "--client-uid", str(os.getuid())), runtime.probe_socket.is_socket))
            api = ("setpriv", "--no-new-privs", sys.executable, "-m", "app.api", "--site-id", self.inventory.site_id,
                   "--lab", self.lab.lab, "--inventory", str(self.inventory_path), "--access-directory", str(access),
                   "--oidc-issuer", issuer, "--oidc-audience", "condonet-pilot", "--oidc-jwks-url", f"{issuer}/jwks",
                   "--incident-db", str(runtime.incidents), "--approval-db", str(runtime.approvals),
                   "--probe-socket", socket, "--action-socket", str(runtime.action_socket), "--port", str(runtime.api_port))
            if os.access("/var/run/docker.sock", os.W_OK):
                api = ("bwrap", "--bind", "/", "/", "--tmpfs", "/run", "--", *api)
            stack.enter_context(self.serve("api", api,
                lambda: runtime.query("GET", "/topology")["inventory"]["revision"] == self.inventory.revision))
            argv = (sys.executable, "-m", "app.collector", "--lab", self.lab.lab, "--site-id", self.inventory.site_id,
                    "--inventory", str(self.inventory_path), "--incident-db", str(runtime.incidents),
                    "--probe-socket", socket, "--out-dir", str(self.output / "collector"))
            self.collector = stack.enter_context(self.serve("collector", argv, self.has_live_samples))
            yield

    def diagnostics(self):
        return self.runtime.query("GET", "/diagnostics")

    def incidents(self):
        return self.runtime.query("GET", "/network-incidents")

    def has_live_samples(self):
        return any(row["point_id"] == "collector" for row in self.diagnostics()["samples"])

    def save(self, output: Path, phase: str, snapshot) -> None:
        write_json(output / f"{phase}.json", snapshot)
        write_json(output / f"{phase}-incidents.json", self.incidents())

    def healthy(self, output: Path, phase: str, since: datetime):
        def check():
            report = self.diagnostics()
            samples = report["samples"]
            if (not report["findings"] and len(samples) == len(self.inventory.points)
                    and all(row["state"] == "up" and stamp(row["observed_at"]) >= since for row in samples)):
                return report
            return None

        snapshot = wait_for(check, 45, f"{phase}: no fully healthy fresh sample batch")
        self.save(output, phase, snapshot)
        return snapshot

    def raw_evidence(self, sample):
        raw = self.runtime.query("GET", f"/diagnostics/evidence/{sample['evidence_id']}")
        require(raw["id"] == sample["evidence_id"], "API raw evidence ID does not match its sample")
        return raw

    def telemetry(self, prometheus_port: int | None):
        snapshot = self.healthy(self.output, "healthy", now())
        states = {row["point_id"]: row for row in snapshot["samples"]}
        access, dns = map(states.__getitem__, ("a101-link", "a201-dns"))
        for sample, node, target in ((access, "asw-a", self.apartment.port), (dns, "apt-b201", f"{DNS_ADDRESS}:53")):
            raw = self.raw_evidence(sample)
            require((raw["source_node"], raw["target"], sample["freshness"]) == (node, target, "fresh"),
                    f"Unexpected probe source, target or freshness for {sample['point_id']}")
            require(raw["evidence"]["container"] == self.lab.node_name(node), "Evidence does not belong to this lab")
            write_json(self.output / f"{sample['point_id']}-evidence.json", raw)
        metrics = self.runtime.client.get("/metrics")
        metrics.raise_for_status()
        require('source_node="asw-a",service="access-eth2"' in metrics.text, "Prometheus series does not include access")
        (self.output / "collector.prom").write_text(metrics.text, encoding="utf-8")
        if prometheus_port is not None:
            def scraped():
                with httpx.Client(base_url=f"http://127.0.0.1:{prometheus_port}", trust_env=False) as client:
                    result = client.get("/api/v1/query", params={"query": 'up{job="condonet"}'})
                    result.raise_for_status()
                    data = result.json()
                    return data if any(row["value"][1] == "1" for row in data["data"]["result"]) else None

            write_json(self.output / "prometheus-up.json", wait_for(scraped, 25, "Prometheus did not scrape Collector"))
        self.results.append({"case": "telemetry", "status": "PASS", "fresh_points": len(states)})

    @contextmanager
    def dns_wrong(self):
        injected = now()
        with self.faults.inject("01", lambda: None):
            yield injected

    @contextmanager
    def collector_paused(self):
        require(self.collector.poll() is None, "Collector is not running")
        injected = now()
        self.collector.send_signal(signal.SIGSTOP)
        try:
            yield injected
        finally:
            self.collector.send_signal(signal.SIGCONT)

    def snapshot_fault(self, output, since, hypothesis, scope_id, affected, expected):
        def check():
            report = self.diagnostics()
            if len(report["findings"]) != 1:
                return None
            finding, = report["findings"]
            if (finding["hypothesis"], finding["scope_id"], finding["affected_apartments"]) != (
                    hypothesis, scope_id, sorted(affected)) or finding["confirmed_cause"] is not None:
                return None
            samples = {row["point_id"]: row for row in report["samples"]}
            return report if all(point in samples and samples[point]["state"] == state
                                 and stamp(samples[point]["observed_at"]) >= since
                                 for point, state in expected.items()) else None

        snapshot = wait_for(check, 45, f"{output.name}: expected data and diagnosis did not arrive")
        self.save(output, "during", snapshot)
        return snapshot

    def check_grouping(self, output, finding, before_ids):
        def created():
            rows = [row for row in self.incidents() if row["id"] not in before_ids]
            return rows if rows else None

        rows = wait_for(created, 10, "Collector did not persist the grouped incident")
        require(len(rows) == 1 and rows[0]["finding"]["scope_id"] == finding["scope_id"]
                and rows[0]["finding"]["hypothesis"] == finding["hypothesis"], "Incorrect persisted incident grouping")
        write_json(output / "grouped-incident.json", rows[0])
        if output.name == "F02":
            first = rows[0]

            def repeated():
                latest = created() or [first]
                require(len(latest) == 1 and latest[0]["id"] == first["id"],
                        "Collector duplicated the floor incident")
                return latest[0] if stamp(latest[0]["last_seen_at"]) > stamp(first["last_seen_at"]) else None

            write_json(output / "deduplicated-incident.json", wait_for(repeated, 25, "No repeat floor observation"))
        return rows[0]

    def record_controls(self, output, phase, controls):
        results = [self.probes.run(probe).record() for probe in controls]
        write_json(output / f"{phase}-independent.json", results)
        for result, expected in zip(results, controls.values(), strict=True):
            require(result["status"] == expected, f"{result['probe_id']}: {result['status']} ({result['reason']})")
        return results

    def show_incident(self, output, identifier):
        from streamlit.testing.v1 import AppTest

        screen = AppTest.from_function(render_incident, args=(self.runtime.client,)).run()
        require(not screen.exception and not screen.error, "Existing Streamlit incident view failed")
        screen.selectbox[1].select(identifier).run()
        detail = self.runtime.query("GET", f"/field/incidents/{identifier}")
        values = [item.value for item in screen.text]
        require(not screen.exception and not screen.error and all(
            any(row["evidence_id"] in value for value in values) for row in detail["finding"]["observations"]),
            "Existing Streamlit incident view did not render the live evidence IDs")
        write_json(output / "streamlit-view.json", {"incident_id": identifier, "options": screen.selectbox[1].options,
                                                  "text": values})

    def run_case(self, case, injection, hypothesis, scope_id, affected, expected, controls=None,
                 ai=False, ui=False):
        output = self.output / case
        output.mkdir()
        row = {"case": case, "status": "FAIL"}
        self.results.append(row)
        self.healthy(output, "before", now())
        before_ids = {item["id"] for item in self.incidents()}
        controls = controls or {}
        if controls:
            self.record_controls(output, "before", dict.fromkeys(controls, "healthy"))
        try:
            with injection as injected:
                row["injected_at"] = injected.isoformat()
                snapshot = self.snapshot_fault(output, injected, hypothesis, scope_id, affected, expected)
                finding, = snapshot["findings"]
                row.update(detected_at=snapshot["observed_at"], scope=finding["scope"], scope_id=scope_id,
                           affected=affected, evidence_ids=[event["evidence_id"] for event in finding["observations"]])
                if controls:
                    self.record_controls(output, "during", controls)
                if case == "F11":
                    require(not snapshot["samples"] and snapshot["stale_samples"], "Expired samples were not identified")
                    require({item["id"] for item in self.incidents()} == before_ids,
                            "Monitoring interruption appeared as a network incident")
                else:
                    raw = [self.raw_evidence(sample) for sample in finding["observations"]]
                    write_json(output / "during-evidence.json", raw)
                    incident = self.check_grouping(output, finding, before_ids)
                    row["incident_id"] = incident["id"]
                    if case == "F08":
                        require(all(entry["evidence"]["answers"] == ["10.60.50.11"] for entry in raw
                                    if entry["probe"] == "dns"), "DNS fixture returned an unexpected address")
                    if ui:
                        self.show_incident(output, incident["id"])
                    if ai:
                        response = self.runtime.client.post(f"/diagnostics/{scope_id}/suggest",
                                                            params={"hypothesis": hypothesis}, timeout=140)
                        response.raise_for_status()
                        suggestion = response.json()
                        evidence = [self.raw_evidence({"evidence_id": key}) for key in suggestion["raw_evidence_ids"]]
                        require(any(item["reason"] == "dns_answer_mismatch" for item in evidence),
                                "Model suggestion does not reference measured DNS evidence")
                        if suggestion["model_status"] == "selected":
                            require(suggestion["read_only_probe"] in suggestion["allowed_read_only_probes"],
                                    "Model selected a probe outside the read-only list")
                        write_json(output / "ollama-evidence.json", evidence)
                        write_json(output / "ollama-suggestion.json", suggestion)
                        row["ollama"] = suggestion["model_status"]
        finally:
            restored = now()
            if "injected_at" in row:
                row["undo_completed_at"] = restored.isoformat()
            after = self.healthy(output, "after", restored)
            row["restored_at"] = after["observed_at"]
            if controls:
                self.record_controls(output, "after", dict.fromkeys(controls, "healthy"))
        row["status"] = "PASS"
        print(f"{case}: PASS", flush=True)

    def outages(self, ai: bool, ui: bool):
        first = [apt.id for apt in self.first.apartments]
        second = [apt.id for apt in self.second.apartments]
        apt = self.apartment.id
        uplink = f"{self.first.switch}-uplink"
        access = self.faults.link_down(self.apartment.node, "eth1", now, gateway=self.apartment.gateway)
        self.run_case("F03", access, "access_path", apt, [apt],
                      {f"{apt}-link": "down", f"{apt}-admin": "up", f"{apt}-gateway": "down",
                       f"{self.sibling.id}-gateway": "up", uplink: "up"}, ui=ui)
        self.run_case("F02", self.faults.link_down(self.first.switch, "eth1", now), "floor_path", self.first.id, first,
                      {uplink: "down", **dict.fromkeys((f"{a}-gateway" for a in first), "down"),
                       **dict.fromkeys((f"{a}-gateway" for a in second), "up")})
        self.run_case("F08", self.dns_wrong(), "dns_failure", "building-a", first + second,
                      {**dict.fromkeys((f"{a}-dns" for a in first + second), "down"),
                       **dict.fromkeys((f"{a}-web" for a in first + second), "up")},
                      {**dict.fromkeys((f"{a}-portal-name-http" for a in first + second), "failed"),
                       **dict.fromkeys((f"{a}-portal-http" for a in first + second), "healthy")}, ai=ai)
        self.run_case("F11", self.collector_paused(), "monitoring_missing", self.inventory.site_id, [], {},
                      {f"{apt}-gateway-icmp": "healthy", f"{apt}-portal-http": "healthy", f"{apt}-wan-http": "healthy"})


def stop(*_):
    raise KeyboardInterrupt


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify an isolated floor pilot through the live Collector and API.")
    parser.add_argument("--lab", required=True)
    parser.add_argument("--site", required=True)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--phase", choices=("telemetry", "faults"), required=True)
    parser.add_argument("--prometheus-port", type=int)
    parser.add_argument("--ollama", action="store_true")
    parser.add_argument("--streamlit", action="store_true")
    args = parser.parse_args()
    if not is_floor_pilot(args.lab):
        parser.error("Use condonet-floor-pilot or a dedicated eight-hex-character suffix")
    signal.signal(signal.SIGTERM, stop)
    output = args.out_dir.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    pilot = PilotChecks(ExpandedVerifier(args.lab, output), args.inventory.resolve(), args.site, output)
    try:
        require(pilot.lab.check("preflight", pilot.lab.topology), "Pilot topology did not pass preflight")
        with (output / "fixture-commands.log").open("w", encoding="utf-8") as pilot.lab.log, pilot.services():
            if args.phase == "telemetry":
                pilot.telemetry(args.prometheus_port)
            else:
                pilot.outages(args.ollama, args.streamlit)
    except (CheckFailed, httpx.HTTPError, OSError, ValueError, KeyboardInterrupt) as error:
        print(f"{args.phase}: FAIL ({error})", file=sys.stderr)
        write_json(output / "summary.json", {"status": "FAIL", "error": str(error), "cases": pilot.results})
        return 1
    write_json(output / "summary.json", {"status": "PASS", "cases": pilot.results})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
