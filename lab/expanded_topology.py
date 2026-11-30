import argparse
import re
from pathlib import Path

import yaml

from app.inventory import ApartmentPath, Asset, Inventory, MeasurementPoint, Source
from lab.expanded import expanded_profile, is_floor_pilot
from lab.topology import DNS_ADDRESS, WAN_ADDRESS


ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "lab" / "condonet.clab.yml"


def insert_before(text, anchor, lines):
    if text.count(anchor) != 1:
        raise ValueError(f"Expected one baseline firewall anchor: {anchor}")
    return text.replace(anchor, "".join(f"        {line}\n" for line in lines) + anchor)


def firewall(base, apartments):
    interfaces = "{ " + ", ".join(f'"eth1.{apt.vlan}"' for apt in apartments) + " }"
    networks = "{ " + ", ".join(str(apt.network) for apt in apartments) + " }"
    pairs = "{ " + ", ".join(f'"eth1.{apt.vlan}" . {apt.gateway}' for apt in apartments) + " }"
    result = insert_before(base, '        iifname "eth2" ip saddr 10.60.254.2 return',
                           [f'iifname "eth1.{apt.vlan}" ip saddr {apt.network} return' for apt in apartments])
    result = insert_before(result, "        counter name input_drop drop", [
        f"iifname . ip daddr {pairs} icmp type echo-request counter name gateway_icmp_allow accept"])
    result = insert_before(result, "        counter name forward_drop drop", [
        f'iifname {interfaces} oifname "eth1.50" ip daddr {DNS_ADDRESS} meta l4proto {{ tcp, udp }} th dport 53 ct state new counter name dns_allow accept',
        f'iifname {interfaces} oifname "eth1.50" ip daddr {DNS_ADDRESS} tcp dport 80 ct state new counter name portal_allow accept',
        f'iifname {interfaces} oifname "eth2" ip daddr {WAN_ADDRESS} tcp dport 80 ct state new counter name wan_http_allow accept'])
    return insert_before(result, '        oifname "eth2" ip saddr { 10.60.10.0/24', [
        f'oifname "eth2" ip saddr {networks} ip daddr {WAN_ADDRESS} tcp dport 80 counter name wan_nat masquerade'])


def inventory_for(site_id, revision, floors, pilot=False):
    building = "building-a"
    assets = [Asset(id=building, kind="building", label="Tòa A"),
              Asset(id="core-sw", kind="switch", label="sw", parent_id=building),
              Asset(id="gw", kind="service", label="Gateway", parent_id=building),
              Asset(id="dns-service", kind="service", label="DNS lab", parent_id=building),
              Asset(id="web-service", kind="service", label="Portal lab", parent_id=building),
              Asset(id="isp", kind="isp_handoff", label="WAN mô phỏng", parent_id=building)]
    points = [MeasurementPoint(id="collector", asset_id=building, source_id="lab", signal="heartbeat")]
    paths = []
    for floor in floors:
        cabinet = f"cabinet-{floor.id}"
        patch = f"patch-{floor.id}"
        uplink = f"{floor.switch}-uplink"
        core_port = f"sw-{floor.core_port}"
        controls = [f"{apt.id}-gateway" for other in floors if other.id != floor.id
                    for apt in (other.apartments if pilot else other.apartments[:1])]
        affected_gateways = [f"{apt.id}-gateway" for apt in floor.apartments] if pilot else []
        assets.extend((Asset(id=floor.id, kind="floor", label=floor.name, parent_id=building),
                       Asset(id=cabinet, kind="cabinet", label=f"Tủ mạng {floor.name}", parent_id=floor.id),
                       Asset(id=patch, kind="patch_panel", label=f"Patch panel {floor.name}", parent_id=cabinet),
                       Asset(id=floor.switch, kind="switch", label=floor.switch, parent_id=cabinet),
                       Asset(id=uplink, kind="port", label=f"{floor.switch}:eth1", parent_id=floor.switch),
                       Asset(id=core_port, kind="port", label=f"sw:{floor.core_port}", parent_id="core-sw")))
        points.extend((MeasurementPoint(id=f"{floor.switch}-device", asset_id=floor.switch, source_id="lab",
                                        signal="device", runner_probe_id=f"{floor.switch}-device", control_ids=controls),
                       MeasurementPoint(id=uplink, asset_id=uplink, source_id="lab", signal="uplink",
                                        runner_probe_id=f"{floor.switch}-uplink-interface", control_ids=controls,
                                        down_control_ids=affected_gateways)))
        for apt in floor.apartments:
            interface, port, outlet = f"{apt.id}-adapter", f"{apt.id}-port", f"{apt.id}-outlet"
            assets.extend((Asset(id=apt.id, kind="apartment", label=apt.name, parent_id=floor.id),
                           Asset(id=interface, kind="port", label=f"{apt.node}:eth1", parent_id=apt.id),
                           Asset(id=outlet, kind="outlet", label=f"Ổ mạng {apt.name}", parent_id=apt.id),
                           Asset(id=port, kind="port", label=f"{floor.switch}:{apt.port}", parent_id=floor.switch)))
            paths.append(ApartmentPath(apartment_id=apt.id, via=[interface, outlet, patch, port, floor.switch,
                                                                 uplink, core_port, "core-sw", "gw", "isp"],
                                       services=["dns-service", "web-service"]))
            siblings = [f"{peer.id}-gateway" for peer in floor.apartments if peer.id != apt.id]
            gateway, link, route = f"{apt.id}-gateway", f"{apt.id}-link", f"{apt.id}-route"
            prerequisite = [gateway, link, route]
            access_asset = port if pilot else interface
            access_probe = f"{apt.id}-access-interface" if pilot else f"{apt.id}-interface"
            access_controls = [*siblings, uplink] if pilot else siblings
            specifications = [
                (link, access_asset, "carrier", access_probe, access_controls),
                (f"{apt.id}-admin", access_asset, "port_admin", access_probe, []),
                (gateway, apt.id, "gateway", f"{apt.id}-gateway-icmp", []),
                (route, apt.id, "route", f"{apt.id}-portal-route", [gateway, link]),
                (f"{apt.id}-dns", "dns-service", "dns", f"{apt.id}-dns-udp", prerequisite),
                (f"{apt.id}-web", "web-service", "web", f"{apt.id}-portal-http", prerequisite),
                (f"{apt.id}-wan", "isp", "wan", f"{apt.id}-wan-http", prerequisite),
            ]
            points.extend(MeasurementPoint(id=identifier, asset_id=asset, source_id="lab", signal=signal,
                                           runner_probe_id=probe, control_ids=control, probe_apartment_id=apt.id)
                          for identifier, asset, signal, probe, control in specifications)
    return Inventory(site_id=site_id, revision=revision, assets=assets, apartment_paths=paths,
                     sources=[Source(id="lab", kind="containerlab")], points=points)


def generate(name: str, site_id: str, output: Path) -> None:
    if not re.fullmatch(r"condonet-[A-Za-z0-9][A-Za-z0-9-]{0,45}", name):
        raise ValueError("Use a separate CondoNet lab name")
    pilot = is_floor_pilot(name)
    revision, floors = expanded_profile(pilot)
    apartments = [apt for floor in floors for apt in floor.apartments]
    topology = yaml.safe_load(BASE.read_text(encoding="utf-8"))
    topology["name"] = name
    content = topology["topology"]
    nodes, links = content["nodes"], content["links"]
    for config in [*nodes.values(), *content["groups"].values()]:
        if "binds" in config:
            config["binds"] = [bind.replace("../configs/", f"{ROOT}/configs/") for bind in config["binds"]]
    node_ids = {node for floor in floors for node in (floor.switch, *(apt.node for apt in floor.apartments))}
    if node_ids & nodes.keys():
        raise ValueError("Expanded lab profile overlaps the baseline node names")
    switch_bind = f"{ROOT}/configs/switch/extended-ports.sh:/condonet/extended-ports.sh:ro"
    nodes["sw"]["binds"].append(switch_bind)
    core_arguments = " ".join(f"{floor.core_port} {apt.vlan}" for floor in floors for apt in floor.apartments)
    nodes["sw"]["exec"].append(f"/bin/sh /condonet/extended-ports.sh core {core_arguments}")
    nodes["gw"]["binds"].extend((f"{ROOT}/configs/gateway/extended-vlans.sh:/condonet/extended-vlans.sh:ro",
                                 f"{output / 'expanded.nft'}:/condonet/expanded.nft:ro"))
    gateway_arguments = " ".join(f"{apt.vlan} {apt.gateway}/{apt.network.prefixlen}" for apt in apartments)
    nodes["gw"]["exec"].append(f"/bin/sh /condonet/extended-vlans.sh {gateway_arguments}")
    for floor in floors:
        arguments = " ".join(f"{apt.port} {apt.vlan}" for apt in floor.apartments)
        nodes[floor.switch] = {"binds": [switch_bind], "exec": [f"/bin/sh /condonet/extended-ports.sh floor {arguments}"]}
        links.append({"endpoints": [f"sw:{floor.core_port}", f"{floor.switch}:eth1"]})
        for apt in floor.apartments:
            commands = [f"/bin/sh /condonet/configure-host.sh {apt.address}/{apt.network.prefixlen} {apt.gateway}"]
            if pilot:
                commands.append(f"""/bin/sh -c 'echo "nameserver {DNS_ADDRESS}" > /etc/resolv.conf'""")
            nodes[apt.node] = {"group": "hosts", "exec": commands}
            links.append({"endpoints": [f"{floor.switch}:{apt.port}", f"{apt.node}:eth1"]})
    settings = inventory_for(site_id, revision, floors, pilot)
    rules = firewall((ROOT / "configs" / "nftables" / "condonet.nft").read_text(encoding="utf-8"), apartments)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (output / "expanded.nft").write_text(rules, encoding="utf-8")
    (output / "inventory.json").write_text(settings.model_dump_json(indent=2) + "\n", encoding="utf-8")
    (output / "condonet-expanded.clab.yml").write_text(yaml.safe_dump(topology, sort_keys=False, allow_unicode=True),
                                                        encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Create an isolated CondoNet expanded lab profile from the baseline.")
    parser.add_argument("--name", required=True)
    parser.add_argument("--site", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        generate(args.name, args.site, args.output.resolve())
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
