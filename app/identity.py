from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import AwareDatetime, Field, model_validator

from app.schemas import Contract, Identifier


Role = Literal["provider_engineer", "condo_admin", "resident"]
Subject = Annotated[str, Field(min_length=1, max_length=255)]
DisplayName = Annotated[str, Field(min_length=1, max_length=160)]


@dataclass(frozen=True)
class Principal:
    issuer: str
    subject: str

    @property
    def audit_actor(self) -> str:
        digest = sha256(f"{self.issuer}\n{self.subject}".encode()).hexdigest()
        return f"oidc-{digest}"


class InvalidAccessToken(ValueError):
    pass


class SigningKeysUnavailable(RuntimeError):
    pass


class OidcVerifier:
    def __init__(self, issuer: str, audience: str, jwks_url: str):
        import jwt

        for url in (issuer, jwks_url):
            parts = urlsplit(url)
            loopback = parts.hostname in {"127.0.0.1", "::1", "localhost"}
            if (not parts.hostname or parts.username or parts.password or parts.fragment or
                    not (parts.scheme == "https" or (parts.scheme == "http" and loopback))):
                raise ValueError("OIDC endpoints require HTTPS or a loopback HTTP endpoint")
        if not audience:
            raise ValueError("OIDC API audience is required")
        self.issuer = issuer
        self.audience = audience
        self.keys = jwt.PyJWKClient(jwks_url, timeout=3)

    def verify(self, token: str) -> Principal:
        import jwt

        if len(token) > 16384:
            raise InvalidAccessToken("Access token exceeds the supported size")
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
                raise jwt.InvalidTokenError("Expected an RS256 token with a signing key ID")
            key = self.keys.get_signing_key(header["kid"])
            claims = jwt.decode(token, key, algorithms=["RS256"], issuer=self.issuer,
                                audience=self.audience,
                                options={"require": ["iss", "aud", "exp", "sub", "iat"]})
        except jwt.PyJWKClientConnectionError as error:
            raise SigningKeysUnavailable from error
        except (jwt.PyJWTError, RecursionError, TypeError, ValueError) as error:
            raise InvalidAccessToken from error
        subject = claims["sub"]
        if not subject.strip() or len(subject) > 255:
            raise InvalidAccessToken("Invalid token subject")
        if header.get("typ") not in ("at+jwt", "application/at+jwt") and claims.get("typ") != "Bearer":
            raise InvalidAccessToken("Expected an OIDC access token")
        return Principal(self.issuer, subject)


class Apartment(Contract):
    site_id: Identifier
    id: Identifier
    display_name: DisplayName
    probe_ids: list[Identifier] = Field(default_factory=list)


class StaffGrant(Contract):
    site_id: Identifier
    subject: Subject
    role: Literal["provider_engineer", "condo_admin"]


class OwnerAssignment(Contract):
    site_id: Identifier
    apartment_id: Identifier
    subject: Subject
    valid_from: AwareDatetime | None = None
    valid_until: AwareDatetime | None = None
    revoked: bool = False

    @model_validator(mode="after")
    def validate_period(self):
        if self.valid_from and self.valid_until and self.valid_from >= self.valid_until:
            raise ValueError("Apartment assignment must expire after it starts")
        return self

    def active_at(self, now: datetime) -> bool:
        return (not self.revoked and (self.valid_from is None or self.valid_from <= now)
                and (self.valid_until is None or now < self.valid_until))


class AccessDirectory(Contract):
    issuer: str
    apartments: list[Apartment]
    staff: list[StaffGrant]
    owners: list[OwnerAssignment]

    @classmethod
    def read(cls, path: Path, issuer: str) -> "AccessDirectory":
        directory = cls.model_validate_json(path.read_bytes())
        if directory.issuer != issuer:
            raise ValueError("Access directory belongs to another OIDC issuer")
        return directory

    @model_validator(mode="after")
    def validate_apartments(self):
        keys = {(apt.site_id, apt.id) for apt in self.apartments}
        if len(keys) != len(self.apartments):
            raise ValueError("Apartment IDs must be unique within a site")
        if any((owner.site_id, owner.apartment_id) not in keys for owner in self.owners):
            raise ValueError("Assignment references an unknown apartment in the site")
        return self

    def staff_roles(self, principal: Principal, site_id: str) -> set[Role]:
        return {grant.role for grant in self.staff
                if (grant.site_id, grant.subject) == (site_id, principal.subject)}

    def assigned_apartments(self, principal: Principal, site_id: str) -> list[Apartment]:
        now = datetime.now(timezone.utc)
        ids = {owner.apartment_id for owner in self.owners
               if (owner.site_id, owner.subject) == (site_id, principal.subject) and owner.active_at(now)}
        return [apt for apt in self.apartments if apt.site_id == site_id and apt.id in ids]
