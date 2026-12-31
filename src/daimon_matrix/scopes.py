"""Root-authorized scope and topology resolution for DM-054."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import uuid
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, cast

from daimon_core.scopes import (
    DIFF_SCHEMA as DIFF_SCHEMA,
)
from daimon_core.scopes import (
    FANOUT_SCHEMA as FANOUT_SCHEMA,
)
from daimon_core.scopes import (
    MAX_CAPABILITIES as MAX_CAPABILITIES,
)
from daimon_core.scopes import (
    MAX_DEADLINE_SPAN_MS as MAX_DEADLINE_SPAN_MS,
)
from daimon_core.scopes import (
    MAX_FANOUT_TARGETS as MAX_FANOUT_TARGETS,
)
from daimon_core.scopes import (
    MAX_RESPONSE_BYTES as MAX_RESPONSE_BYTES,
)
from daimon_core.scopes import (
    ME_SCHEMA as ME_SCHEMA,
)
from daimon_core.scopes import (
    REQUEST_DOMAIN as REQUEST_DOMAIN,
)
from daimon_core.scopes import (
    REQUEST_FIELDS as REQUEST_FIELDS,
)
from daimon_core.scopes import (
    REQUEST_SCHEMA as REQUEST_SCHEMA,
)
from daimon_core.scopes import (
    RESOLUTION_DOMAIN as RESOLUTION_DOMAIN,
)
from daimon_core.scopes import (
    RESOLUTION_SCHEMA as RESOLUTION_SCHEMA,
)
from daimon_core.scopes import (
    RESPONSE_DOMAIN as RESPONSE_DOMAIN,
)
from daimon_core.scopes import (
    RESPONSE_FIELDS as RESPONSE_FIELDS,
)
from daimon_core.scopes import (
    RESPONSE_SCHEMA as RESPONSE_SCHEMA,
)
from daimon_core.scopes import (
    SCOPE_NAMES as SCOPE_NAMES,
)
from daimon_core.scopes import (
    SYNC_PLAN_SCHEMA as SYNC_PLAN_SCHEMA,
)
from daimon_core.scopes import (
    WE_SCHEMA as WE_SCHEMA,
)
from daimon_core.scopes import (
    ScopeError as ScopeError,
)
from daimon_core.scopes import (
    ScopeExchangeStore as ScopeExchangeStore,
)
from daimon_core.scopes import (
    _closed,
    _origin,
    _text,
    _uint,
    _uuid_text,
)
from daimon_core.scopes import (
    create_scope_request as create_scope_request,
)
from daimon_core.scopes import (
    create_scope_response as create_scope_response,
)
from daimon_core.scopes import (
    foundation_scope as foundation_scope,
)
from daimon_core.scopes import (
    validate_scope_request as validate_scope_request,
)
from daimon_core.scopes import (
    validate_scope_response as validate_scope_response,
)

from .authority_epochs import RootHistoryAuthority
from .canonical import b64url, canonical_bytes
from .cluster import (
    BODY_SNAPSHOT_SCHEMA,
    ClusterEvidenceError,
    validate_body_snapshot,
    validate_realm_snapshot,
    validate_surface_snapshot,
)
from .identity import VerificationError, verify_embodiment_credential
from .ledger import Ledger
from .projections import ProjectionEngine
from .relationships import RelationshipError, VerifiedTribeSnapshot
from .routes import RouteCoordinator, RouteError
from .sync import SyncEngine
from .weave import (
    BoundHistoryAuthority,
    EventSigner,
    RootAuthority,
    RootAuthorityInventory,
)

Clock = Callable[[], int]
TribeProvider = Callable[[str, int], VerifiedTribeSnapshot]
MEMBERSHIP_RESOLUTION_SCHEMA = "dm.tribe.membership-resolution/v1"
MEMBERSHIP_SOURCE = "dm.tribe.admission/v1"


class MembershipRegistryView(Protocol):
    def policy(self, tribe_ref: str) -> Mapping[str, Any] | None: ...

    def members(self, tribe_ref: str) -> list[dict[str, Any]]: ...


@dataclass(frozen=True)
class TribeMembership:
    """The steward-signed membership a v4 host adopted (specs/tribe-membership.md).

    `registry` answers who is a member; `bodies(being_ref)` returns the active
    embodiment ids of a member's authority this host trusts. On a host that has
    it, `/tribe` is answered from it alone: the legacy group application and its
    relationship snapshot are never read for membership (§4).
    """

    registry: MembershipRegistryView
    bodies: Callable[[str], Sequence[str]]
    # What the last readings of the peers leave open (§4.1); never the roster.
    readings: Callable[[str], Mapping[str, Any]] | None = None


BodyReader = Callable[[str, str, str, int], Mapping[str, Any]]


class PeerCall(Protocol):
    def __call__(
        self,
        target: Mapping[str, Any],
        request: Mapping[str, Any],
        deadline_ms: int,
    ) -> Mapping[str, Any]: ...


def _evidence(value: Mapping[str, Any]) -> str:
    digest = hashlib.sha256(canonical_bytes(value)).digest()
    return "dm:scope-evidence:v1:" + b64url(digest)


@dataclass(frozen=True)
class ScopeResolver:
    ledger: Ledger
    clock: Clock
    router: RouteCoordinator | None = None
    body_capabilities: tuple[str, ...] = ()
    body_reader: BodyReader | None = None
    tribes: Mapping[str, VerifiedTribeSnapshot] | None = None
    tribe_provider: TribeProvider | None = None
    tribe_authority_resolver: Callable[[str], Any] | None = None
    peer_embodiments: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(
            self.ledger.authority,
            (
                RootAuthority,
                RootAuthorityInventory,
                RootHistoryAuthority,
                BoundHistoryAuthority,
            ),
        ):
            raise ScopeError("scope_requires_root_authority")
        if len(self.body_capabilities) > MAX_CAPABILITIES or list(
            self.body_capabilities
        ) != sorted(set(self.body_capabilities)):
            raise ScopeError("invalid_body_capabilities")
        for capability in self.body_capabilities:
            _text(capability, "invalid_body_capabilities", 128)
        self.ledger.authority.validate_origin(
            self.ledger.local_origin, require_active=True
        )
        active = [
            row
            for row in self.authority.manifest.value["embodiments"]
            if row["status"] == "active"
        ]
        if len({row["embodiment_id"] for row in active}) != len(active):
            raise ScopeError("ambiguous_active_incarnation")
        active_ids = {str(row["embodiment_id"]) for row in active}
        local_id = self.ledger.local_origin["embodiment_id"]
        if (
            not isinstance(self.peer_embodiments, frozenset)
            or local_id in self.peer_embodiments
            or not self.peer_embodiments <= active_ids
        ):
            raise ScopeError("invalid_peer_topology")

    @property
    def authority(self) -> RootAuthority:
        authority = self.ledger.authority
        if isinstance(authority, BoundHistoryAuthority):
            return authority.active
        if isinstance(authority, RootHistoryAuthority):
            return authority.active
        if isinstance(authority, RootAuthority):
            return authority
        if isinstance(authority, RootAuthorityInventory):
            return authority.local
        raise ScopeError("scope_requires_root_authority")

    @property
    def local_origin(self) -> dict[str, str]:
        return copy.deepcopy(dict(self.ledger.local_origin))

    def me(self) -> dict[str, Any]:
        return self._me_at(_uint(self.clock(), "invalid_scope_time"))

    def _me_at(self, now: int) -> dict[str, Any]:
        return {
            **self._identity_at(now),
            "heads": SyncEngine(self.ledger).heads(),
            "effective": ProjectionEngine(self.ledger).snapshot(),
        }

    def identity(self) -> dict[str, Any]:
        """Current identity and real body admission, without projecting history."""
        return self._identity_at(_uint(self.clock(), "invalid_scope_time"))

    def surface(self) -> dict[str, Any]:
        """Read this admitted body's OS surface without claiming a /here roster."""
        reader = getattr(self.body_reader, "surface", None)
        if not callable(reader):
            raise ScopeError("surface_snapshot_unavailable", retryable=True)
        now = _uint(self.clock(), "invalid_scope_time")
        origin = self.local_origin
        try:
            value = reader(
                origin["body_ref"],
                origin["embodiment_id"],
                origin["incarnation_id"],
                now,
            )
        except (OSError, ValueError) as exception:
            raise ScopeError(
                "surface_snapshot_unavailable", retryable=True
            ) from exception
        try:
            surface = validate_surface_snapshot(
                value,
                body_ref=origin["body_ref"],
                embodiment_id=origin["embodiment_id"],
                incarnation_id=origin["incarnation_id"],
                evaluated_at_ms=now,
            )
        except ClusterEvidenceError as exception:
            raise ScopeError("surface_snapshot_rejected") from exception
        self.authority.validate_origin(origin, require_active=True)
        return {
            "schema": "dm.scope.me-surface/v1",
            "being_ref": self.authority.manifest.being_ref,
            "manifest_hash": self.authority.manifest.digest,
            "origin": origin,
            "evaluated_at_ms": now,
            "surface": surface,
        }

    def realm(self) -> dict[str, Any]:
        """Observe this body's current native OS realm through its admitted parent."""
        reader = getattr(self.body_reader, "realm", None)
        if not callable(reader):
            raise ScopeError("realm_snapshot_unavailable", retryable=True)
        now = _uint(self.clock(), "invalid_scope_time")
        origin = self.local_origin
        try:
            value = reader(
                origin["body_ref"],
                origin["embodiment_id"],
                origin["incarnation_id"],
                now,
            )
        except (OSError, ValueError) as exception:
            raise ScopeError(
                "realm_snapshot_unavailable", retryable=True
            ) from exception
        try:
            realm = validate_realm_snapshot(
                value,
                body_ref=origin["body_ref"],
                embodiment_id=origin["embodiment_id"],
                incarnation_id=origin["incarnation_id"],
                evaluated_at_ms=now,
            )
        except ClusterEvidenceError as exception:
            raise ScopeError("realm_snapshot_rejected") from exception
        self.authority.validate_origin(origin, require_active=True)
        return {
            "schema": "dm.scope.realm-status/v1",
            "being_ref": self.authority.manifest.being_ref,
            "manifest_hash": self.authority.manifest.digest,
            "origin": origin,
            "evaluated_at_ms": now,
            "realm": realm,
            "resource_meaning": "kernel-os-observation-not-process-allowance-or-grant",
            "controls": "not-established",
        }

    def discovery(self, *, scope: str, request_id: str) -> dict[str, Any]:
        """Discover admitted Cluster bodies without creating a messaging plan."""
        request_id = _uuid_text(request_id, "invalid_scope_request_id")
        foundation_scope(scope, view="discovery")
        here = scope == "/here"
        reader = getattr(
            self.body_reader, "surface_inventory" if here else "inventory", None
        )
        if not callable(reader):
            raise ScopeError("cluster_inventory_unavailable", retryable=True)
        now = _uint(self.clock(), "invalid_scope_time")
        origin = self.local_origin
        try:
            value = reader(
                origin["body_ref"],
                origin["embodiment_id"],
                origin["incarnation_id"],
                now,
            )
        except (OSError, ValueError, RuntimeError) as exception:
            raise ScopeError(
                "cluster_inventory_unavailable", retryable=True
            ) from exception
        code = "cluster_inventory_rejected"
        wrapper = _closed(
            value,
            {"schema", "body", "inventory"} | ({"surface"} if here else set()),
            code,
        )
        if wrapper["schema"] != (
            "dm.cluster-surface-inventory-snapshot/v1"
            if here
            else "dm.cluster-inventory-snapshot/v1"
        ):
            raise ScopeError(code)
        try:
            body = validate_body_snapshot(
                wrapper["body"],
                body_ref=origin["body_ref"],
                embodiment_id=origin["embodiment_id"],
                incarnation_id=origin["incarnation_id"],
                evaluated_at_ms=now,
            )
        except ClusterEvidenceError as exception:
            raise ScopeError(code) from exception
        if body["state"] != "running" or body["observed_at_ms"] != now:
            raise ScopeError(code)
        surface = None
        if here:
            try:
                surface = validate_surface_snapshot(
                    wrapper["surface"],
                    body_ref=origin["body_ref"],
                    embodiment_id=origin["embodiment_id"],
                    incarnation_id=origin["incarnation_id"],
                    evaluated_at_ms=now,
                )
            except ClusterEvidenceError as exception:
                raise ScopeError(code) from exception
        inventory = _closed(
            wrapper["inventory"],
            {
                "schema",
                "authority_key_id",
                "observed_at_ms",
                "items",
                "scanned",
                "truncated",
            },
            code,
        )
        if inventory["schema"] != (
            "dm.cluster.admission-surfaces/v1"
            if here
            else "dm.cluster.admission-inventory/v1"
        ):
            raise ScopeError(code)
        authority = _text(inventory["authority_key_id"], code)
        at = _uint(inventory["observed_at_ms"], code)
        scanned = _uint(inventory["scanned"], code)
        items = inventory["items"]
        if (
            scanned > 256
            or type(inventory["truncated"]) is not bool
            or not isinstance(items, list)
            or len(items) > scanned
        ):
            raise ScopeError(code)
        text_fields = {
            "being_ref",
            "body_ref",
            "embodiment_id",
            "incarnation_id",
            "credential_id",
            "manifest_hash",
            "resource_ref",
            "proof_ref",
        }
        members = []
        unavailable = []
        resources = []
        local = False
        for item in items:
            row = _closed(
                item,
                text_fields
                | {"fencing_token", "lease_expires_at_ms"}
                | ({"surface"} if here else set()),
                code,
            )
            member: dict[str, Any] = {
                field: _text(row[field], code, 1024) for field in text_fields
            }
            member["fencing_token"] = _uint(row["fencing_token"], code)
            member["lease_expires_at_ms"] = _uint(row["lease_expires_at_ms"], code)
            resource = (
                "embodiment-admission:sha256:"
                + hashlib.sha256(
                    json.dumps(
                        [row["being_ref"], row["embodiment_id"]],
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ).encode()
                ).hexdigest()
            )
            if row["resource_ref"] != resource or member["lease_expires_at_ms"] <= at:
                raise ScopeError(code)
            resources.append(resource)
            is_local = row["being_ref"] == self.authority.manifest.being_ref and all(
                row[key] == origin[key]
                for key in ("body_ref", "embodiment_id", "incarnation_id")
            )
            local |= is_local
            if here:
                observed = row["surface"]
                if observed is None:
                    if is_local:
                        raise ScopeError(code)
                    unavailable.append(
                        {
                            **{
                                key: member[key]
                                for key in (
                                    "being_ref",
                                    "body_ref",
                                    "embodiment_id",
                                    "incarnation_id",
                                )
                            },
                            "reason": "surface-not-reported",
                        }
                    )
                    continue
                reported = _closed(
                    observed,
                    {"domain", "surface_ref", "reported_at_ms", "evidence"},
                    code,
                )
                when = _uint(reported["reported_at_ms"], code)
                ref = reported["surface_ref"]
                if (
                    reported["domain"] != "native-linux-os"
                    or reported["evidence"] != "admitted-launch-report"
                    or when > at
                    or not isinstance(ref, str)
                    or re.fullmatch(r"dm:surface:v1:[0-9a-f]{64}", ref) is None
                ):
                    raise ScopeError(code)
                assert surface is not None
                if ref != surface["surface_ref"]:
                    if is_local:
                        raise ScopeError(code)
                    continue
                member["surface"] = dict(reported)
            members.append({**member, "process_response": "not-observed"})
        if resources != sorted(set(resources)) or (
            not local and not inventory["truncated"]
        ):
            raise ScopeError(code)
        result = {
            "schema": "dm.scope.discovery/v1",
            "request_id": request_id,
            "scope": scope,
            "being_ref": self.authority.manifest.being_ref,
            "origin": origin,
            "evaluated_at_ms": now,
            "authority_key_id": authority,
            "authority_observed_at_ms": at,
            "members": members,
            "partial": inventory["truncated"],
            "scanned": scanned,
        }
        if here:
            result.update(
                surface=surface,
                unavailable=unavailable,
                partial=inventory["truncated"] or bool(unavailable),
            )
        if scope == "/we":
            # Validate the complete parent observation before selecting our own
            # being. Configured routes and manifest history are not live bodies.
            own = [
                row
                for row in members
                if row["being_ref"] == self.authority.manifest.being_ref
            ]
            coordinates = ("body_ref", "embodiment_id", "incarnation_id")
            observed = {tuple(row[key] for key in coordinates) for row in own}
            missing = [
                {
                    **{key: row[key] for key in coordinates},
                    "reason": "not-observed-in-local-cluster",
                }
                for row in self._members()
                if row["status"] == "active"
                and tuple(row[key] for key in coordinates) not in observed
            ]
            result.update(
                members=own,
                unavailable=missing,
                partial=inventory["truncated"] or bool(missing),
                coverage="current-local-cluster-admissions",
            )
        return result

    def _identity_at(self, now: int) -> dict[str, Any]:
        origin = self.local_origin
        body: Mapping[str, Any] | None = None
        if self.body_reader is not None:
            try:
                value = self.body_reader(
                    origin["body_ref"],
                    origin["embodiment_id"],
                    origin["incarnation_id"],
                    now,
                )
            except OSError as exception:
                raise ScopeError(
                    "body_snapshot_unavailable", retryable=True
                ) from exception
            except (ScopeError, ValueError) as exception:
                raise ScopeError("body_snapshot_rejected") from exception
            if not isinstance(value, Mapping):
                raise ScopeError("body_snapshot_rejected")
            try:
                body = validate_body_snapshot(
                    value,
                    body_ref=origin["body_ref"],
                    embodiment_id=origin["embodiment_id"],
                    incarnation_id=origin["incarnation_id"],
                    evaluated_at_ms=now,
                )
            except ClusterEvidenceError as exception:
                raise ScopeError("body_snapshot_rejected") from exception
        member = self.authority.validate_origin(origin, require_active=True)
        return {
            "schema": ME_SCHEMA,
            "being_ref": self.authority.manifest.being_ref,
            "manifest_hash": self.authority.manifest.digest,
            "evaluated_at_ms": now,
            "origin": origin,
            "credential_ref": member["embodiment_credential_id"],
            "incarnation_authorization_ref": member["incarnation_authorization_id"],
            "body_capabilities": list(self.body_capabilities),
            "body": body,
        }

    def we(self) -> dict[str, Any]:
        return self._we_at(_uint(self.clock(), "invalid_scope_time"))

    def _we_at(self, now: int) -> dict[str, Any]:
        rows = [self._topology(member, now) for member in self._members()]
        return {
            "schema": WE_SCHEMA,
            "being_ref": self.authority.manifest.being_ref,
            "manifest_hash": self.authority.manifest.digest,
            "evaluated_at_ms": now,
            "local_origin": self.local_origin,
            "embodiments": rows,
            "partial": any(
                row["manifest_status"] == "active"
                and row["availability"] not in {"local", "available"}
                for row in rows
            ),
        }

    def _members(self) -> list[Mapping[str, Any]]:
        return sorted(
            self.authority.manifest.value["embodiments"],
            key=lambda row: (row["embodiment_id"], row["incarnation_id"]),
        )

    def _topology(self, member: Mapping[str, Any], now: int) -> dict[str, Any]:
        credential = self.authority.credentials[member["embodiment_credential_id"]]
        try:
            body = verify_embodiment_credential(
                credential,
                self.authority.state,
                at_ms=now,
                allow_revoked_history=member["status"] == "retired",
            )
        except VerificationError as exception:
            if member["status"] == "active":
                raise ScopeError("active_manifest_credential_invalid") from exception
            body = credential["body"]
        principals = copy.deepcopy(body["transport_principals"])
        local = member["embodiment_id"] == self.local_origin["embodiment_id"]
        route: Mapping[str, Any] | None = None
        availability = "retired" if member["status"] == "retired" else "unconfigured"
        if member["status"] == "active" and local:
            availability = "local"
        elif (
            member["status"] == "active"
            and member["embodiment_id"] in self.peer_embodiments
        ):
            availability = "available"
        elif member["status"] == "active" and self.router is not None:
            try:
                route = self.router.inspect_recipient(
                    recipient_id=cast(str, member["embodiment_id"])
                )
                candidates = cast(list[Mapping[str, Any]], route["candidates"])
                availability = (
                    "available"
                    if any(candidate["available"] for candidate in candidates)
                    else "unavailable"
                    if candidates
                    else "unconfigured"
                )
            except RouteError as exception:
                if exception.code != "route_profile_disabled":
                    raise ScopeError("route_topology_rejected") from exception
                availability = "unconfigured"
        core = {
            "body_ref": member["body_ref"],
            "embodiment_id": member["embodiment_id"],
            "incarnation_id": member["incarnation_id"],
            "manifest_status": member["status"],
            "transport_principals": principals,
            "availability": availability,
            "route": copy.deepcopy(route),
        }
        return {**core, "evidence_ref": _evidence(core)}

    def diff(self) -> dict[str, Any]:
        projection = ProjectionEngine(self.ledger).snapshot()
        by_origin: dict[str, Counter[str]] = {}
        for entry in projection["entries"]:
            origin = entry["origin"]["embodiment_id"]
            by_origin.setdefault(origin, Counter())[entry["state"]] += 1
        summaries = [
            {
                "embodiment_id": embodiment,
                "states": dict(sorted(states.items())),
            }
            for embodiment, states in sorted(by_origin.items())
        ]
        return {
            "schema": DIFF_SCHEMA,
            "being_ref": self.authority.manifest.being_ref,
            "manifest_hash": self.authority.manifest.digest,
            "local_embodiment_id": self.local_origin["embodiment_id"],
            "projection_hash": projection["projection_hash"],
            "origin_summaries": summaries,
            "entries": copy.deepcopy(projection["entries"]),
        }

    def sync_plan(self, *, request_id: str, limit: int) -> dict[str, Any]:
        request_id = _uuid_text(request_id, "invalid_scope_request_id")
        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or not 1 <= limit <= 256
        ):
            raise ScopeError("invalid_scope_sync_limit")
        topology = self.we()
        targets = []
        engine = SyncEngine(self.ledger)
        for row in topology["embodiments"]:
            if (
                row["manifest_status"] != "active"
                or row["embodiment_id"] == self.local_origin["embodiment_id"]
            ):
                continue
            target_request_id = str(
                uuid.uuid5(
                    uuid.UUID(request_id),
                    f"{row['embodiment_id']}\x00{row['incarnation_id']}",
                )
            )
            targets.append(
                {
                    "embodiment_id": row["embodiment_id"],
                    "incarnation_id": row["incarnation_id"],
                    "availability": row["availability"],
                    "evidence_ref": row["evidence_ref"],
                    "request": engine.request(
                        request_id=target_request_id, limit=limit
                    ),
                }
            )
        return {
            "schema": SYNC_PLAN_SCHEMA,
            "plan_id": request_id,
            "targets": targets,
            "partial": any(row["availability"] != "available" for row in targets),
        }

    def tribe(
        self, *, tribe_ref: str, membership: TribeMembership | None = None
    ) -> dict[str, Any]:
        at_ms = _uint(self.clock(), "invalid_scope_time")
        if membership is not None:
            return self._membership_at(membership, tribe_ref=tribe_ref, at_ms=at_ms)
        return self._tribe_at(tribe_ref=tribe_ref, at_ms=at_ms)

    def _membership_at(
        self, membership: TribeMembership, *, tribe_ref: str, at_ms: int
    ) -> dict[str, Any]:
        """Members of one tribe from adopted admissions without adopted removal."""
        _text(tribe_ref, "invalid_tribe_ref")
        policy = membership.registry.policy(tribe_ref)
        if policy is None:
            raise ScopeError("tribe_not_configured")
        being_ref = self.authority.manifest.being_ref
        rows = membership.registry.members(tribe_ref)
        if not any(row["being_ref"] == being_ref for row in rows):
            raise ScopeError("tribe_membership_not_active")
        return {
            "schema": MEMBERSHIP_RESOLUTION_SCHEMA,
            "tribe_ref": tribe_ref,
            "membership_source": MEMBERSHIP_SOURCE,
            "steward_kid": policy["steward_kid"],
            "co_signer_being_ref": policy["co_signer_being_ref"],
            "requester_principal_id": being_ref,
            "members": [
                {
                    "tribe_ref": tribe_ref,
                    "principal_id": row["being_ref"],
                    "membership_ref": row["admission_id"],
                    "authority_manifest_hash": row["authority_manifest_hash"],
                    "home": row["home"],
                    "admitted_at_ms": row["issued_at_ms"],
                    "state": "active",
                }
                for row in rows
            ],
            # Membership never grants a resource; shared resources stay with
            # their own grants (DM-082 cards and grants), read separately.
            "resources": "not-granted-by-membership",
            **(
                {}
                if membership.readings is None
                else {"peer_readings": dict(membership.readings(tribe_ref))}
            ),
            "evaluated_at_ms": at_ms,
        }

    def _tribe_at(self, *, tribe_ref: str, at_ms: int) -> dict[str, Any]:
        _text(tribe_ref, "invalid_tribe_ref")
        snapshot = None if self.tribes is None else self.tribes.get(tribe_ref)
        if snapshot is None and self.tribe_provider is not None:
            try:
                snapshot = self.tribe_provider(tribe_ref, at_ms)
            except (RelationshipError, ValueError) as exception:
                raise ScopeError("tribe_not_configured") from exception
        if snapshot is None:
            raise ScopeError("tribe_not_configured")
        being_ref = self.authority.manifest.being_ref
        members = cast(Sequence[Mapping[str, Any]], snapshot.value["members"])
        principal = (
            being_ref
            if any(member["principal_id"] == being_ref for member in members)
            else self.local_origin["principal_id"]
        )
        try:
            return snapshot.resolve(principal_id=principal, at_ms=at_ms)
        except RelationshipError as exception:
            raise ScopeError(exception.code) from exception

    def resolution(
        self,
        *,
        scope: str,
        request_id: str,
        tribe_ref: str | None = None,
        membership: TribeMembership | None = None,
    ) -> dict[str, Any]:
        request_id = _uuid_text(request_id, "invalid_scope_request_id")
        now = _uint(self.clock(), "invalid_scope_time")
        foundation_scope(scope, view="resolve")
        targets: list[dict[str, Any]] = []
        if scope == "/me":
            self._me_at(now)
            origins: Sequence[Mapping[str, Any]] = [self.local_origin]
        elif scope == "/we":
            origins = [
                row
                for row in self._we_at(now)["embodiments"]
                if row["manifest_status"] == "active"
            ]
        else:
            if tribe_ref is None:
                raise ScopeError("tribe_ref_required")
            if membership is not None:
                tribe = self._membership_at(membership, tribe_ref=tribe_ref, at_ms=now)
                origins = []
                for member in cast(list[Mapping[str, Any]], tribe["members"]):
                    bodies = sorted(set(membership.bodies(str(member["principal_id"]))))
                    if not bodies:
                        # Authority not adopted yet: retried, never guessed.
                        raise ScopeError(
                            "tribe_member_authority_required", retryable=True
                        )
                    origins.extend(
                        {**member, "embodiment_id": embodiment_id}
                        for embodiment_id in bodies
                    )
            else:
                tribe = self._tribe_at(tribe_ref=tribe_ref, at_ms=now)
                origins = cast(list[Mapping[str, Any]], tribe["members"])
            if membership is None and self.tribe_authority_resolver is not None:
                expanded: list[Mapping[str, Any]] = []
                for member in origins:
                    resolved = self.tribe_authority_resolver(
                        str(member["principal_id"])
                    )
                    authority = (
                        resolved.active
                        if isinstance(resolved, RootHistoryAuthority)
                        else resolved
                    )
                    if (
                        not isinstance(authority, RootAuthority)
                        or authority.manifest.being_ref != member["principal_id"]
                    ):
                        raise ScopeError("tribe_member_authority_required")
                    for body in authority.manifest.value["embodiments"]:
                        if body["status"] == "active":
                            expanded.append(
                                {**member, "embodiment_id": body["embodiment_id"]}
                            )
                origins = expanded
        for row in origins:
            embodiment_id = cast(str, row["embodiment_id"])
            relationship = scope == "/tribe"
            targets.append(
                {
                    "scope_kind": "relationship" if relationship else "we",
                    "recipient_type": "relationship" if relationship else "embodiment",
                    "recipient_id": row["membership_ref"]
                    if relationship
                    else embodiment_id,
                    "receipt_origin_embodiment_id": embodiment_id,
                    "evidence_cursor": _evidence(
                        {
                            "request_id": request_id,
                            "scope": scope,
                            "target": embodiment_id,
                        }
                    ),
                }
            )
        targets.sort(
            key=lambda row: (
                row["recipient_type"],
                row["recipient_id"],
                row["receipt_origin_embodiment_id"],
            )
        )
        identities = [
            (r["recipient_type"], r["recipient_id"], r["receipt_origin_embodiment_id"])
            for r in targets
        ]
        if (
            not targets
            or len(targets) > MAX_FANOUT_TARGETS
            or len(identities) != len(set(identities))
        ):
            raise ScopeError("invalid_scope_targets")
        core = {
            "schema": RESOLUTION_SCHEMA,
            "request_id": request_id,
            "being_ref": self.authority.manifest.being_ref,
            "manifest_hash": self.authority.manifest.digest,
            "scope": scope,
            "tribe_ref": tribe_ref,
            "evaluated_at_ms": now,
            "origin": self.local_origin,
            "targets": targets,
        }
        return {
            **core,
            "resolution_hash": hashlib.sha256(
                RESOLUTION_DOMAIN + canonical_bytes(core)
            ).hexdigest(),
        }


def serve_scope_request(
    resolver: ScopeResolver,
    signer: EventSigner,
    store: ScopeExchangeStore,
    request: Mapping[str, Any],
) -> dict[str, Any]:
    observed_now = resolver.clock()
    unsigned_deadline = request.get("deadline_ms")
    validation_time = (
        min(observed_now, unsigned_deadline)
        if isinstance(unsigned_deadline, int)
        and not isinstance(unsigned_deadline, bool)
        else observed_now
    )
    validated = validate_scope_request(
        request, resolver.authority, now_ms=validation_time
    )
    cached = store.freeze_request(validated, direction="inbound")
    if cached is not None:
        return copy.deepcopy(dict(cached))
    if observed_now > validated["deadline_ms"]:
        raise ScopeError("scope_request_expired")
    try:
        response = create_scope_response(
            resolver,
            signer,
            validated,
            status="responded",
            content=resolver.me(),
            error=None,
        )
    except ScopeError as exception:
        if exception.code in {
            "scope_request_expired",
            "scope_response_too_large",
            "body_snapshot_rejected",
        }:
            response = create_scope_response(
                resolver,
                signer,
                validated,
                status="refused",
                content=None,
                error=exception.code,
            )
        else:
            raise
    return store.cache_inbound_response(validated, response)


@dataclass(frozen=True)
class ScopeFanout:
    resolver: ScopeResolver
    signer: EventSigner
    store: ScopeExchangeStore
    peer_call: PeerCall

    def execute(
        self,
        *,
        request_id: str,
        deadline_ms: int,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> dict[str, Any]:
        request = create_scope_request(
            self.resolver,
            self.signer,
            request_id=request_id,
            deadline_ms=deadline_ms,
            max_response_bytes=max_response_bytes,
        )
        return self.execute_exact(request)

    def execute_exact(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Retry one previously issued request without changing a byte."""

        deadline_ms = request.get("deadline_ms")
        if not isinstance(deadline_ms, int) or isinstance(deadline_ms, bool):
            raise ScopeError("invalid_scope_request")
        validated = validate_scope_request(
            request,
            self.resolver.authority,
            now_ms=min(self.resolver.clock(), deadline_ms),
        )
        if _origin(validated["requester"]) != self.resolver.local_origin:
            raise ScopeError("scope_requester_mismatch")
        request = validated
        self.store.freeze_request(request, direction="outbound")
        topology = self.resolver.we()
        outcomes: list[dict[str, Any]] = []
        for target in topology["embodiments"]:
            if (
                target["manifest_status"] != "active"
                or target["embodiment_id"]
                == self.resolver.local_origin["embodiment_id"]
            ):
                continue
            principals = sorted(
                {
                    row["principal_id"]
                    for row in target["transport_principals"]
                    if isinstance(row, Mapping)
                    and isinstance(row.get("principal_id"), str)
                }
            )
            identity = {
                "body_ref": target["body_ref"],
                "embodiment_id": target["embodiment_id"],
                "incarnation_id": target["incarnation_id"],
                "principal_ids": principals,
            }
            base = {
                "target": identity,
                "availability": target["availability"],
                "evidence_ref": target["evidence_ref"],
            }
            if not principals:
                outcomes.append(
                    {
                        **base,
                        "state": "unavailable",
                        "response": None,
                        "error": "target_principal_absent",
                    }
                )
                continue
            if target["availability"] != "available":
                outcomes.append({**base, "state": "unavailable", "response": None})
                continue
            if self.resolver.clock() > deadline_ms:
                outcomes.append({**base, "state": "missing", "response": None})
                continue
            try:
                raw = self.peer_call(target, request, deadline_ms)
                response = validate_scope_response(
                    raw,
                    request,
                    self.resolver.authority,
                    expected_origin={
                        key: identity[key]
                        for key in ("body_ref", "embodiment_id", "incarnation_id")
                    },
                )
                response = self.store.record_response(response)
                state = "responded" if response["status"] == "responded" else "refused"
                outcomes.append({**base, "state": state, "response": response})
            except TimeoutError:
                outcomes.append({**base, "state": "missing", "response": None})
            except OSError:
                outcomes.append(
                    {
                        **base,
                        "state": "unavailable",
                        "response": None,
                        "error": "peer_unavailable",
                    }
                )
            except ScopeError as exception:
                outcomes.append(
                    {
                        **base,
                        "state": "refused",
                        "response": None,
                        "error": exception.code,
                    }
                )
        outcomes.sort(
            key=lambda row: (
                row["target"]["embodiment_id"],
                row["target"]["incarnation_id"],
            )
        )
        return {
            "schema": FANOUT_SCHEMA,
            "request": request,
            "local": self.resolver.me(),
            "outcomes": outcomes,
            "partial": any(row["state"] != "responded" for row in outcomes),
            "completed_at_ms": self.resolver.clock(),
        }


__all__ = [
    "BODY_SNAPSHOT_SCHEMA",
    "DIFF_SCHEMA",
    "FANOUT_SCHEMA",
    "ME_SCHEMA",
    "RESOLUTION_SCHEMA",
    "SYNC_PLAN_SCHEMA",
    "WE_SCHEMA",
    "ScopeError",
    "ScopeExchangeStore",
    "ScopeFanout",
    "ScopeResolver",
    "create_scope_request",
    "create_scope_response",
    "serve_scope_request",
    "validate_scope_request",
    "validate_scope_response",
]
