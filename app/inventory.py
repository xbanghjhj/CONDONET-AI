from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, model_validator

from app.schemas import Contract, Identifier


AssetKind = Literal["building", "floor", "cabinet", "switch", "port", "patch_panel", "outlet",
                    "apartment", "isp_handoff", "service"]
Signal = Literal["carrier", "uplink", "device", "port_admin", "gateway", "route", "dns", "web", "wan", "heartbeat"]
SourceKind = Literal["containerlab", "snmpv3", "syslog", "replay"]
Label = Annotated[str, Field(min_length=1, max_length=160)]


class Asset(Contract):
    id: Identifier
    kind: AssetKind
    label: Label
    parent_id: Identifier | None = None


class ApartmentPath(Contract):
    apartment_id: Identifier
    via: Annotated[list[Identifier], Field(min_length=1)]
    services: list[Identifier] = Field(default_factory=list)


class Source(Contract):
    id: Identifier
    kind: SourceKind
    target: Label | None = None
    credentials_ref: Label | None = None

    @model_validator(mode="after")
    def validate_access(self):
        if self.kind == "snmpv3" and (not self.target or not self.credentials_ref):
            raise ValueError("SNMPv3 source needs a target and read-only credentials reference")
        if self.kind == "syslog" and not self.target:
            raise ValueError("Syslog source needs a configured sender")
        return self


class MeasurementPoint(Contract):
    id: Identifier
    asset_id: Identifier
    source_id: Identifier
    signal: Signal
    runner_probe_id: Identifier | None = None
    probe_apartment_id: Identifier | None = None
    control_ids: list[Identifier] = Field(default_factory=list)
    down_control_ids: list[Identifier] = Field(default_factory=list)
    ttl_seconds: Annotated[int, Field(ge=1, le=3600)] = 25


class Inventory(Contract):
    site_id: Identifier
    revision: Identifier
    assets: list[Asset]
    apartment_paths: list[ApartmentPath]
    sources: list[Source]
    points: list[MeasurementPoint]

    @classmethod
    def read(cls, path: Path, site_id: str) -> "Inventory":
        inventory = cls.model_validate_json(path.read_bytes())
        if inventory.site_id != site_id:
            raise ValueError("Inventory belongs to another site")
        return inventory

    @model_validator(mode="after")
    def validate_mapping(self):
        assets = {asset.id: asset for asset in self.assets}
        points = {point.id: point for point in self.points}
        sources = {source.id: source for source in self.sources}
        paths = {path.apartment_id for path in self.apartment_paths}
        if (len(assets), len(points), len(sources), len(paths)) != (
                len(self.assets), len(self.points), len(self.sources), len(self.apartment_paths)):
            raise ValueError("Inventory IDs and apartment paths must be unique")
        for asset in self.assets:
            ancestors = {asset.id}
            parent = asset.parent_id
            while parent:
                if parent not in assets or parent in ancestors:
                    raise ValueError("Inventory hierarchy contains an unknown parent or a cycle")
                ancestors.add(parent)
                parent = assets[parent].parent_id
        for path in self.apartment_paths:
            if path.apartment_id not in assets or assets[path.apartment_id].kind != "apartment":
                raise ValueError("Network path must start at an inventory apartment")
            if (len(path.via) != len(set(path.via)) or not set(path.via) <= assets.keys()
                    or path.apartment_id in path.via or assets[path.via[-1]].kind != "isp_handoff"):
                raise ValueError("There must be one ordered, acyclic path to a known ISP handoff")
            if any(key not in assets or assets[key].kind != "service" for key in path.services):
                raise ValueError("Apartment service dependencies must reference known services")
        for point in self.points:
            controls = set(point.control_ids) | set(point.down_control_ids)
            if (point.asset_id not in assets or point.source_id not in sources
                    or not controls <= points.keys() or point.id in controls
                    or set(point.control_ids) & set(point.down_control_ids)):
                raise ValueError("Measurement point references an unknown asset, source or control")
            if point.runner_probe_id and sources[point.source_id].kind != "containerlab":
                raise ValueError("Runner probe IDs apply only to Containerlab sources")
            if point.probe_apartment_id and point.probe_apartment_id not in paths:
                raise ValueError("Measurement point refers to an apartment outside the mapping")
        return self

    def ancestor(self, asset_id: str, kind: AssetKind) -> str | None:
        indexed = {asset.id: asset for asset in self.assets}
        current = indexed[asset_id]
        while current.kind != kind and current.parent_id:
            current = indexed[current.parent_id]
        return current.id if current.kind == kind else None

    def depends_on(self, asset_id: str) -> set[str]:
        return {path.apartment_id for path in self.apartment_paths
                if asset_id == path.apartment_id or asset_id in path.via or asset_id in path.services}
