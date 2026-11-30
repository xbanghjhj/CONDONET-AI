import argparse
import json
import shlex
import subprocess
from pathlib import Path

from lab.expanded import expanded_profile, is_floor_pilot
from lab.policy import load_cases, require
from lab.topology import DNS_ADDRESS, HOSTS, WAN_ADDRESS, WAN_GATEWAY
from scripts.verify import LabVerifier


ISOLATION_PORT = 18080
ISOLATION_MARKER = "CondoNet apartment isolation control"
ISOLATION_SERVER = f"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

class Control(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write({ISOLATION_MARKER.encode()!r})

with ThreadingHTTPServer((sys.argv[1], {ISOLATION_PORT}), Control) as server:
    Thread(target=server.serve_forever, daemon=True).start()
    sys.stdin.buffer.read(1)
    server.shutdown()
"""


class ExpandedVerifier(LabVerifier):
    def __init__(self, lab, output):
        super().__init__(lab, output, load_cases())
        self.pilot = is_floor_pilot(lab)
        _, self.floors = expanded_profile(self.pilot)
        self.apartments = tuple(apt for floor in self.floors for apt in floor.apartments)

    def topology(self):
        interfaces = {host.name: {"lo", "eth1"} for host in HOSTS}
        interfaces.update({"sw": {"lo", "br0", *(f"eth{i}" for i in range(1, 7)),
                                  *(floor.core_port for floor in self.floors)},
                           "gw": {"lo", "eth1", "eth2", *(f"eth1.{host.vlan}" for host in HOSTS),
                                  *(f"eth1.{apt.vlan}" for apt in self.apartments)}, "wan": {"lo", "eth1"}})
        peers = [("sw", "eth1", "gw", "eth1"), ("gw", "eth2", "wan", "eth1")]
        peers.extend(("sw", host.port, host.name, "eth1") for host in HOSTS)
        for floor in self.floors:
            interfaces[floor.switch] = {"lo", "br0", "eth1", *(apt.port for apt in floor.apartments)}
            peers.append(("sw", floor.core_port, floor.switch, "eth1"))
            for apt in floor.apartments:
                peers.append((floor.switch, apt.port, apt.node, "eth1"))
                interfaces[apt.node] = {"lo", "eth1"}
        self.check_topology(interfaces, peers)

    def vlan(self):
        core = self.bridge_vlans("sw")
        for host in HOSTS:
            require(core[host.port] == {host.vlan: {"PVID", "Egress Untagged"}}, f"Invalid baseline port {host.port}")
        require(core["eth1"] == {node.vlan: set() for node in (*HOSTS, *self.apartments)},
                "Core trunk does not match baseline and apartment VLANs")
        for floor in self.floors:
            tagged = {apt.vlan: set() for apt in floor.apartments}
            switch = self.bridge_vlans(floor.switch)
            require(core[floor.core_port] == switch["eth1"] == tagged, f"Invalid trunk for {floor.switch}")
            for apt in floor.apartments:
                require(switch[apt.port] == {apt.vlan: {"PVID", "Egress Untagged"}}, f"Invalid access VLAN for {apt.id}")

    def routing(self):
        super().routing()
        for apt in self.apartments:
            interface = f"eth1.{apt.vlan}"
            device, = self.node_json("gw", "ip", "-j", "-d", "link", "show", "dev", interface)
            vlan = device["linkinfo"]
            require(device.get("link") == "eth1" and vlan["info_kind"] == "vlan"
                    and vlan["info_data"]["id"] == apt.vlan and vlan["info_data"]["protocol"] == "802.1Q",
                    f"Incorrect 802.1Q gateway interface for {apt.id}")
            require(self.ipv4("gw", interface) == {(apt.gateway, apt.network.prefixlen)}, f"Wrong gateway for {apt.id}")
            require(self.ipv4(apt.node, "eth1") == {(apt.address, apt.network.prefixlen)}, f"Wrong IP for {apt.id}")
            self.default_route(apt.node, apt.gateway, "eth1")

    def apartment_services(self, apt):
        self.node(apt.node, *self.ping_args(apt.gateway))
        for transport in ("+notcp", "+tcp"):
            answer = self.node(apt.node, "dig", f"@{DNS_ADDRESS}", transport, "+short", "+time=2", "+tries=1",
                               "portal.condo.test", "A")
            require(answer.strip() == DNS_ADDRESS, f"Wrong DNS answer in {apt.id}")
        require("CondoNet Portal" in self.http(apt.node, f"http://{DNS_ADDRESS}/"), f"Wrong portal in {apt.id}")
        if self.pilot:
            require("CondoNet Portal" in self.http(apt.node, "http://portal.condo.test/"),
                    f"Portal by name failed in {apt.id}")
        response = json.loads(self.http(apt.node, f"http://{WAN_ADDRESS}/source"))
        require(response["source"] == WAN_GATEWAY, f"NAT mismatch in {apt.id}")

    def apartment_isolation(self):
        for destination in self.apartments:
            server_args = ("docker", "exec", "-i", self.node_name(destination.node), "timeout", "25",
                           "python3", "-c", ISOLATION_SERVER, destination.address)
            self.log.write(f"$ {shlex.join(server_args)}\n")
            self.log.flush()
            with subprocess.Popen(server_args, stdin=subprocess.PIPE, stdout=self.log, stderr=self.log) as server:
                try:
                    url = f"http://{destination.address}:{ISOLATION_PORT}/"
                    curl = ("curl", "--noproxy", "*", "-fsS", "--connect-timeout", "1", "--max-time", "2")
                    local = self.node(destination.node, *curl, "--retry", "3", "--retry-connrefused",
                                      "--retry-delay", "1", url)
                    require(local == ISOLATION_MARKER, f"{destination.node} did not serve the HTTP control")
                    for source in self.apartments:
                        if source.id == destination.id:
                            continue
                        before = self.counter("forward_drop")
                        blocked = self.command_result(*self.node_args(source.node, *curl, url))
                        require(blocked.returncode == 28 and not blocked.stdout,
                                f"Unexpected HTTP result from {source.node} to {destination.node}")
                        self.increased("forward_drop", before)
                finally:
                    server.stdin.close()
                    try:
                        server.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        server.terminate()

    def run(self):
        baseline = super().run()
        blocked = None if baseline else "baseline policy matrix"
        for apt in self.apartments:
            self.check(f"apartment-services-{apt.id}", (lambda: self.apartment_services(apt)) if baseline else None,
                       blocked)
        self.check("apartment-isolation", self.apartment_isolation if baseline else None, blocked)
        summary = {"lab": self.lab, "checks": self.checks}
        (self.output / "expanded-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        return all(item["status"] == "PASS" for item in self.checks)


def main():
    parser = argparse.ArgumentParser(description="Verify the expanded CondoNet Containerlab profile and baseline policy.")
    parser.add_argument("--lab", required=True)
    parser.add_argument("--out-dir", required=True, type=Path)
    args = parser.parse_args()
    output = args.out_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    return 0 if ExpandedVerifier(args.lab, output).run() else 1


if __name__ == "__main__":
    raise SystemExit(main())
