import json
import re
from dataclasses import dataclass
from functools import cache
from ipaddress import IPv4Network
from pathlib import Path


PROFILE = Path(__file__).with_name("expanded-profile.json")


@dataclass(frozen=True)
class ApartmentNode:
    id: str
    node: str
    name: str
    vlan: int
    network: IPv4Network
    port: str

    @property
    def address(self):
        return str(self.network[10])

    @property
    def gateway(self):
        return str(self.network[1])


@dataclass(frozen=True)
class FloorNode:
    id: str
    name: str
    switch: str
    core_port: str
    apartments: tuple[ApartmentNode, ...]


def is_floor_pilot(lab: str) -> bool:
    return re.fullmatch(r"condonet-floor-pilot(?:-[a-f0-9]{8})?", lab) is not None


@cache
def expanded_profile(pilot: bool = False):
    document = json.loads(PROFILE.read_text(encoding="utf-8"))
    floors = []
    for row in document["floors"]:
        apartments = tuple(ApartmentNode(item["id"], item["pilot_node"] if pilot else item["id"],
                                         item["name"], item["vlan"],
                                         IPv4Network(item["network"]), item["port"])
                           for item in row["apartments"])
        floors.append(FloorNode(row["id"], row["name"], row["switch"], row["core_port"], apartments))
    nodes = [floor.switch for floor in floors] + [apt.node for floor in floors for apt in floor.apartments]
    apartment_ids = [apt.id for floor in floors for apt in floor.apartments]
    vlans = [apt.vlan for floor in floors for apt in floor.apartments]
    networks = [apt.network for floor in floors for apt in floor.apartments]
    ports = [floor.core_port for floor in floors]
    if (not floors or len(set(nodes)) != len(nodes) or len(set(ports)) != len(ports)
            or len(set(apartment_ids)) != len(apartment_ids)
            or any(not re.fullmatch(r"[a-z][a-z0-9-]{0,28}", node) for node in nodes)
            or any(not re.fullmatch(r"eth(?:[7-9]|[1-9][0-9])", port) for port in ports)
            or any(not floor.apartments or any(not re.fullmatch(r"eth[2-9][0-9]*", apt.port)
                   for apt in floor.apartments) or len({apt.port for apt in floor.apartments}) != len(floor.apartments)
                   for floor in floors)
            or len(set(vlans)) != len(vlans) or any(not isinstance(vid, int) or not 200 < vid < 4095 for vid in vlans)
            or len(set(networks)) != len(networks) or any(net.prefixlen != 24 or not net.subnet_of(
                IPv4Network("10.61.0.0/16")) for net in networks)):
        raise ValueError("Expanded lab profile has invalid or duplicate nodes, VLANs, links or addresses")
    return ("floor-pilot-1" if pilot else document["revision"]), tuple(floors)
