import argparse
import json
import signal
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from threading import Event, Lock, Thread
from time import monotonic, monotonic_ns
from uuid import uuid4

from app.incident_store import IncidentStore
from app.inventory import Inventory
from app.metrics import METRICS_ADDRESS, MetricsServer
from app.network_diagnosis import NetworkDiagnosis
from app.network_incidents import NetworkIncidentStore
from app.schemas import PROBE_TIMEOUT, known_probes
from app.site_storage import bind_empty_or_scoped, require_legacy_storage
from app.telemetry import ContainerlabTelemetry, TelemetryStore
from lab.expanded import is_floor_pilot
from lab.topology import HOST_BY_NAME, container_name
from runner.probe_socket import ProbeClient
from runner.read_tools import MONITORED_PROBES, ProbeResult, ReadOnlyRunner

SAMPLE_INTERVAL = 10
STALE_AFTER = 25
FAILURE_THRESHOLD = 3
DEDUP_WINDOW = 120
PROBE_CONCURRENCY = 16
INCIDENT_PROBES = {"http", "dns"}


class SocketCollectorProbes:
    def __init__(self, lab, socket_path):
        self.lab = lab
        self.probes = known_probes(is_floor_pilot(lab))
        self.client = ProbeClient(socket_path, PROBE_TIMEOUT)

    def run(self, probe_id):
        probe = self.probes[probe_id]
        sample = self.client.run(probe_id)
        source = (probe.id, probe.source_node, probe.service, probe.tool, probe.target,
                  container_name(self.lab, probe.source_node))
        if (sample.probe_id, sample.source_node, sample.service, sample.probe, sample.target,
                sample.evidence.get("container")) != source:
            return ProbeResult.observed(probe, "missing", "invalid_runner_result")
        stamp = datetime.fromisoformat(sample.timestamp)
        if stamp.tzinfo is None:
            return ProbeResult.observed(probe, "missing", "invalid_runner_result")
        return ProbeResult(probe, sample.status, sample.reason, sample.evidence, sample.measurements,
                           stamp, sample.id)


@dataclass
class Incident:
    id: str
    last_qualified_at: float
    active: bool = True


class JsonlEvidence:
    def __init__(self, output, store=None, telemetry=None):
        output.mkdir(parents=True, exist_ok=False)
        self.output = output
        self.store = store
        self.telemetry = telemetry

    def __call__(self, stream, record):
        with (self.output / f"{stream}.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
        if self.store is not None:
            self.store.record_collector(stream, record)
        if self.telemetry is not None and stream == "probes":
            self.telemetry.record_probe(record)


class Collector:
    def __init__(self, runner, emit, probe_ids=MONITORED_PROBES, telemetry=None, network_incidents=None):
        self.runner = runner
        self.emit = emit
        self.probes = tuple(runner.probes[probe_id] for probe_id in probe_ids)
        if not self.probes or len({probe.labels for probe in self.probes}) != len(self.probes):
            raise ValueError("Collector needs at least one probe and unique metric labels")
        self.latest = {}
        self.telemetry = telemetry
        self.network_incidents = network_incidents
        self.streaks = {}
        self.incidents = {}
        self.poll_lock = Lock()
        self.state_lock = Lock()

    def collect_probe(self, probe):
        try:
            result = self.runner.run(probe.id)
        except Exception as error:
            return ProbeResult.observed(probe, "missing", "runner_exception",
                                        {"error_type": type(error).__name__})
        if (not isinstance(result, ProbeResult) or result.probe != probe
                or result.status not in {"healthy", "failed", "missing", "expected_deny"}):
            return ProbeResult.observed(probe, "missing", "invalid_runner_result")
        return result

    @staticmethod
    def incident_event(event, incident, result, reason, evidence_ids):
        return {
            "event": event, "id": incident.id, "timestamp": result.record()["timestamp"],
            "monotonic_ns": monotonic_ns(),
            "recorded_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "source_node": result.probe.source_node, "service": result.probe.service,
            "probe": result.probe.tool, "reason": reason, "evidence_ids": evidence_ids,
        }

    def track_incident(self, result):
        probe = result.probe
        if probe.source_node not in HOST_BY_NAME:
            return None, ()
        previous = self.latest.get(probe.id)
        if result.status != "failed" or probe.tool not in INCIDENT_PROBES:
            self.streaks.pop(probe.id, None)
            events = []
            if result.status == "healthy" and probe.tool in INCIDENT_PROBES:
                for (source, service, reason), incident in self.incidents.items():
                    if incident.active and (source, service) == probe.labels[:2]:
                        incident.active = False
                        events.append(self.incident_event("incident_recovered", incident,
                                                          result, reason, [result.id]))
            return None, events

        age = (result.timestamp - previous.timestamp).total_seconds() if previous else None
        if (previous is None or previous.status != "failed" or previous.reason != result.reason
                or not 0 <= age <= STALE_AFTER):
            self.streaks[probe.id] = deque(maxlen=FAILURE_THRESHOLD)
        streak = self.streaks.setdefault(probe.id, deque(maxlen=FAILURE_THRESHOLD))
        streak.append(result.id)
        if len(streak) < FAILURE_THRESHOLD:
            return None, ()

        key = (*probe.labels[:2], result.reason)
        incident = self.incidents.get(key)
        timestamp = result.timestamp.timestamp()
        if incident and 0 <= timestamp - incident.last_qualified_at <= DEDUP_WINDOW:
            incident.last_qualified_at = timestamp
            incident.active = True
            event = "incident_deduplicated"
        else:
            incident = Incident(uuid4().hex, timestamp)
            self.incidents[key] = incident
            event = "incident_opened"
        return incident.id, (self.incident_event(event, incident, result, result.reason, list(streak)),)

    def poll(self):
        with self.poll_lock:
            with ThreadPoolExecutor(max_workers=min(PROBE_CONCURRENCY, len(self.probes))) as workers:
                results = tuple(workers.map(self.collect_probe, self.probes))
            with self.state_lock:
                for result in results:
                    mapped = (self.telemetry is not None and self.network_incidents is not None
                              and result.probe.id in self.telemetry.probes)
                    incident_id, events = (None, ()) if mapped else self.track_incident(result)
                    self.latest[result.probe.id] = result
                    record = result.record()
                    if incident_id:
                        record["incident_id"] = incident_id
                    self.emit("probes", record)
                    for event in events:
                        self.emit("incidents", event)
            if self.telemetry is not None:
                self.telemetry.heartbeat()
                if self.network_incidents is not None:
                    now = datetime.now(timezone.utc)
                    diagnosis = NetworkDiagnosis(self.telemetry.store.inventory)
                    self.network_incidents.observe(diagnosis.assess(self.telemetry.store.current(now, "live")),
                                                  now, "live")
            return results

    def snapshot(self):
        with self.state_lock:
            return tuple((probe, self.latest.get(probe.id)) for probe in self.probes)

    def run(self, stop):
        deadline = monotonic()
        while not stop.is_set():
            self.poll()
            deadline += SAMPLE_INTERVAL
            now = monotonic()
            if deadline <= now:
                missed = int((now - deadline) // SAMPLE_INTERVAL) + 1
                deadline += missed * SAMPLE_INTERVAL
            stop.wait(deadline - now)


def collect(args, store=None):
    runner = SocketCollectorProbes(args.lab, args.probe_socket) if args.probe_socket else ReadOnlyRunner(args.lab)
    telemetry = None
    network_incidents = None
    probe_ids = MONITORED_PROBES
    if args.inventory:
        inventory = Inventory.read(args.inventory, args.site_id)
        telemetry = ContainerlabTelemetry(TelemetryStore(args.incident_db, inventory))
        if not telemetry.probes.keys() <= runner.probes.keys():
            raise ValueError("Inventory contains an unavailable lab probe")
        probe_ids = tuple(dict.fromkeys((*probe_ids, *telemetry.probes)))
        network_incidents = NetworkIncidentStore(args.incident_db, inventory.site_id, inventory.revision)
    collector = Collector(runner, JsonlEvidence(args.out_dir, store, telemetry), probe_ids, telemetry,
                          network_incidents)
    if args.once:
        collector.poll()
        return

    stop = Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    with MetricsServer(collector, STALE_AFTER) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            address, port = METRICS_ADDRESS
            print(f"Collecting {args.lab} every {SAMPLE_INTERVAL}s into {args.out_dir}. "
                  f"Metrics at http://{address}:{port}/metrics", flush=True)
            collector.run(stop)
        finally:
            server.shutdown()
            worker.join()


def main():
    parser = argparse.ArgumentParser(description="Collect read-only CondoNet lab probes.")
    parser.add_argument("--lab", required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--incident-db", type=Path)
    parser.add_argument("--probe-socket", type=Path)
    parser.add_argument("--site-id")
    parser.add_argument("--inventory", type=Path)
    args = parser.parse_args()
    if args.site_id and (not args.incident_db or not args.probe_socket):
        parser.error("Scoped Collector requires an incident DB and a read-only runner socket")
    if args.inventory and not args.site_id:
        parser.error("Versioned inventory requires an explicit site ID")
    try:
        if args.incident_db:
            if args.site_id:
                bind_empty_or_scoped(args.incident_db, args.site_id, args.lab, "incidents")
            else:
                require_legacy_storage(args.incident_db)
            with IncidentStore(args.incident_db) as store:
                collect(args, store)
        else:
            collect(args)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
