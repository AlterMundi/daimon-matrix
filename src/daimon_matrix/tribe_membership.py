"""Tribe membership v2: steward-signed records every host adopts by itself.

Normative contract: `specs/tribe-membership.md`. Membership of a being in a
tribe is an adopted admission with no adopted removal. Admission is signed by
the steward (Nicolas) plus, when the tribe's policy names one, its co-signer
(CompAII for our own tribe). Removal is signed by the steward alone. A being
may be a member of several tribes; every question takes the tribe explicitly.

Records travel next to the mailbox bindings; each host verifies them itself and
keeps a receipt of what it adopted. Nothing here grants a resource, reads the
legacy group application or starts any attention.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from daimon_core.canonical import b64url, canonical_bytes, domain_bytes, unb64url

from .steward_passkey import PasskeyError, StewardKey

POLICY_SCHEMA = "dm.tribe.admission-policy/v1"
ADMISSION_SCHEMA = "dm.tribe.admission/v1"
REMOVAL_SCHEMA = "dm.tribe.removal/v1"
CREDENTIAL_SCHEMA = "dm.tribe.steward-credential/v1"
CREDENTIAL_ACTIONS = ("add", "retire")
ADOPTION_SCHEMA = "dm.tribe.membership-adoption/v1"
BEING_REF = re.compile(r"^dm:being:v1:[A-Za-z0-9_-]{43}$")
ADDRESS = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}@[a-z0-9][a-z0-9.-]{0,252}$")
HASH = re.compile(r"^[0-9a-f]{64}$")
MAX_RECORDS = 4096

_FIELDS = {
    POLICY_SCHEMA: {
        "schema",
        "tribe_ref",
        "steward_kid",
        "co_signer_being_ref",
        "issued_at_ms",
    },
    ADMISSION_SCHEMA: {
        "schema",
        "tribe_ref",
        "admission_id",
        "being_ref",
        "authority_manifest_hash",
        "home",
        "endpoint",
        "issued_at_ms",
    },
    REMOVAL_SCHEMA: {
        "schema",
        "tribe_ref",
        "removal_id",
        "admission_id",
        "being_ref",
        "issued_at_ms",
    },
    CREDENTIAL_SCHEMA: {
        "schema",
        "tribe_ref",
        "steward_kid",
        "action",
        "credential",
        "issued_at_ms",
    },
}
# Order in which a publication is adopted: a removal needs its admission, an
# admission needs its tribe's policy and a steward credential (§3.2) needs the
# policy that names its co-signer. adopt_all retries what an earlier record
# in the same publication unlocks.
ORDER = (POLICY_SCHEMA, CREDENTIAL_SCHEMA, ADMISSION_SCHEMA, REMOVAL_SCHEMA)

Signer = Callable[[bytes], bytes]
"""Signs a preimage with an Ed25519 key held outside this process's models."""


class MembershipError(ValueError):
    """A refused record; `code` is stable and safe to show."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class InactiveCoSignature(MembershipError):
    """The co-signature is by a body that is not active for this host."""


def _text(value: Any, maximum: int = 240) -> bool:
    return isinstance(value, str) and 0 < len(value) <= maximum


def _uuid(value: Any) -> bool:
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _signature(signer: Signer, schema: str, body: Mapping[str, Any]) -> str:
    raw = signer(domain_bytes(schema, body))
    if not isinstance(raw, bytes) or len(raw) != 64:
        raise MembershipError("membership_signer_failed")
    return str(b64url(raw))


def _verified(public: bytes | None, schema: str, body: Any, signature: Any) -> bool:
    if public is None or not isinstance(signature, str):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(
            unb64url(signature, length=64), domain_bytes(schema, body)
        )
    except (InvalidSignature, ValueError):
        return False
    return True


def steward_kid(public: bytes) -> str:
    """Stable id of an Ed25519 steward key: SHA-256 over the raw public key.

    A passkey steward's id is `steward_key(descriptor).kid` (§3.1).
    """
    if not isinstance(public, bytes) or len(public) != 32:
        raise MembershipError("membership_steward_invalid")
    return "steward:" + hashlib.sha256(public).hexdigest()[:32]


def steward_key(value: Any) -> StewardKey:
    """The pinned steward key: raw Ed25519 (bytes or b64url) or a passkey descriptor."""
    try:
        return StewardKey.parse(value)
    except PasskeyError as error:
        raise MembershipError("membership_steward_invalid") from error


def record_digest(record: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(dict(record))).hexdigest()


def _signed(
    body: dict[str, Any],
    *,
    steward: Signer,
    co_signer: tuple[str, Signer] | None,
) -> dict[str, Any]:
    _check_body(body)
    schema = body["schema"]
    signatures: dict[str, Any] = {
        "steward": {
            "kid": body.get("steward_kid") or "",
            "signature": _signature(steward, schema, body),
        }
    }
    if co_signer is not None:
        embodiment_id, sign = co_signer
        signatures["co_signer"] = {
            "embodiment_id": embodiment_id,
            "signature": _signature(sign, schema, body),
        }
    return {"record": body, "signatures": signatures}


def policy_body(
    *,
    tribe_ref: str,
    steward_kid: str,
    co_signer_being_ref: str | None,
    issued_at_ms: int,
) -> dict[str, Any]:
    """An unsigned policy body, for a steward who signs elsewhere (a passkey)."""
    body = {
        "schema": POLICY_SCHEMA,
        "tribe_ref": tribe_ref,
        "steward_kid": steward_kid,
        "co_signer_being_ref": co_signer_being_ref,
        "issued_at_ms": issued_at_ms,
    }
    _check_body(body)
    return body


def admission_body(
    *,
    tribe_ref: str,
    admission_id: str,
    being_ref: str,
    authority_manifest_hash: str,
    home: str,
    endpoint: str | None,
    issued_at_ms: int,
) -> dict[str, Any]:
    """An unsigned admission body, for a steward who signs elsewhere."""
    body = {
        "schema": ADMISSION_SCHEMA,
        "tribe_ref": tribe_ref,
        "admission_id": admission_id,
        "being_ref": being_ref,
        "authority_manifest_hash": authority_manifest_hash,
        "home": home,
        "endpoint": endpoint,
        "issued_at_ms": issued_at_ms,
    }
    _check_body(body)
    return body


def removal_body(
    *,
    tribe_ref: str,
    removal_id: str,
    admission_id: str,
    being_ref: str,
    issued_at_ms: int,
) -> dict[str, Any]:
    """An unsigned removal body, for a steward who signs elsewhere."""
    body = {
        "schema": REMOVAL_SCHEMA,
        "tribe_ref": tribe_ref,
        "removal_id": removal_id,
        "admission_id": admission_id,
        "being_ref": being_ref,
        "issued_at_ms": issued_at_ms,
    }
    _check_body(body)
    return body


def credential_body(
    *,
    tribe_ref: str,
    steward_kid: str,
    action: str,
    credential: Any,
    issued_at_ms: int,
) -> dict[str, Any]:
    """An unsigned steward credential change (§3.2): add or retire one key.

    `steward_kid` is the steward's pinned key id (the policy's); `credential`
    is the added or retired key as `membership.steward` would carry it.
    """
    body = {
        "schema": CREDENTIAL_SCHEMA,
        "tribe_ref": tribe_ref,
        "steward_kid": steward_kid,
        "action": action,
        "credential": steward_key(credential).published(),
        "issued_at_ms": issued_at_ms,
    }
    _check_body(body)
    return body


def signed_by_steward_key(
    records: list[Mapping[str, Any]], kid: str
) -> dict[str, list[dict[str, Any]]]:
    """The texts that lose their proof for a new host when a steward key retires.

    `credentials` are the changes of other keys that `kid` signed, `removals` and
    `admissions` the records.
    """
    found: dict[str, list[dict[str, Any]]] = {
        "credentials": [],
        "removals": [],
        "admissions": [],
    }
    for record in records:
        body, signatures = _shape(record)
        if signatures.get("steward", {}).get("kid") != kid:
            continue
        if body["schema"] == REMOVAL_SCHEMA:
            found["removals"].append(body)
        elif body["schema"] == ADMISSION_SCHEMA:
            found["admissions"].append(body)
        elif (
            body["schema"] == CREDENTIAL_SCHEMA
            and steward_key(body["credential"]).kid != kid
        ):
            found["credentials"].append(body)
    return found


def with_steward(body: Mapping[str, Any], entry: Mapping[str, Any]) -> dict[str, Any]:
    """A record from a body and a steward signature made elsewhere (§3.1)."""
    _check_body(dict(body))
    return {"record": dict(body), "signatures": {"steward": dict(entry)}}


def co_sign(
    record: Mapping[str, Any], embodiment_id: str, signer: Signer
) -> dict[str, Any]:
    """Add the co-signer's signature to a steward-signed record."""
    body, signatures = _shape(record)
    if "co_signer" in signatures:
        raise MembershipError("membership_record_invalid")
    signatures["co_signer"] = {
        "embodiment_id": embodiment_id,
        "signature": _signature(signer, body["schema"], body),
    }
    return {"record": body, "signatures": signatures}


def sign_policy(
    *,
    tribe_ref: str,
    steward: Signer,
    steward_public: bytes,
    co_signer_being_ref: str | None = None,
    co_signer: tuple[str, Signer] | None = None,
    issued_at_ms: int,
) -> dict[str, Any]:
    """The tribe's admission policy, signed by the steward (and co-signer)."""
    body = {
        "schema": POLICY_SCHEMA,
        "tribe_ref": tribe_ref,
        "steward_kid": steward_kid(steward_public),
        "co_signer_being_ref": co_signer_being_ref,
        "issued_at_ms": issued_at_ms,
    }
    return _signed(body, steward=steward, co_signer=co_signer)


def sign_admission(
    *,
    tribe_ref: str,
    being_ref: str,
    authority_manifest_hash: str,
    home: str,
    endpoint: str | None,
    steward: Signer,
    steward_public: bytes,
    co_signer: tuple[str, Signer] | None = None,
    issued_at_ms: int,
    admission_id: str | None = None,
) -> dict[str, Any]:
    """Admit one being to one tribe; the co-signer signs when policy names one."""
    body = {
        "schema": ADMISSION_SCHEMA,
        "tribe_ref": tribe_ref,
        "admission_id": admission_id or str(uuid.uuid4()),
        "being_ref": being_ref,
        "authority_manifest_hash": authority_manifest_hash,
        "home": home,
        "endpoint": endpoint,
        "issued_at_ms": issued_at_ms,
    }
    record = _signed(body, steward=steward, co_signer=co_signer)
    record["signatures"]["steward"]["kid"] = steward_kid(steward_public)
    return record


def sign_removal(
    *,
    tribe_ref: str,
    admission_id: str,
    being_ref: str,
    signer: Signer,
    signer_public: bytes,
    issued_at_ms: int,
    removal_id: str | None = None,
    co_signer: tuple[str, Signer] | None = None,
) -> dict[str, Any]:
    """End one admission. Only the steward's signature is valid for this."""
    body = {
        "schema": REMOVAL_SCHEMA,
        "tribe_ref": tribe_ref,
        "removal_id": removal_id or str(uuid.uuid4()),
        "admission_id": admission_id,
        "being_ref": being_ref,
        "issued_at_ms": issued_at_ms,
    }
    record = _signed(body, steward=signer, co_signer=co_signer)
    record["signatures"]["steward"]["kid"] = steward_kid(signer_public)
    return record


def _check_body(body: Any) -> None:
    if not isinstance(body, dict):
        raise MembershipError("membership_record_invalid")
    schema = body.get("schema")
    fields = _FIELDS.get(schema) if isinstance(schema, str) else None
    if fields is None or set(body) != fields:
        raise MembershipError("membership_record_invalid")
    issued = body["issued_at_ms"]
    if not _text(body["tribe_ref"]) or type(issued) is not int or issued < 0:
        raise MembershipError("membership_record_invalid")
    if schema == CREDENTIAL_SCHEMA:
        if not _text(body["steward_kid"]) or body["action"] not in CREDENTIAL_ACTIONS:
            raise MembershipError("membership_record_invalid")
        if steward_key(body["credential"]).kid == body["steward_kid"] and (
            body["action"] == "add"
        ):
            raise MembershipError("membership_record_invalid")
        return
    if schema == POLICY_SCHEMA:
        co = body["co_signer_being_ref"]
        if not _text(body["steward_kid"]) or not (
            co is None or (isinstance(co, str) and BEING_REF.match(co))
        ):
            raise MembershipError("membership_record_invalid")
        return
    if not isinstance(body["being_ref"], str) or not BEING_REF.match(body["being_ref"]):
        raise MembershipError("membership_record_invalid")
    if not _uuid(body["admission_id"]):
        raise MembershipError("membership_record_invalid")
    if schema == ADMISSION_SCHEMA:
        endpoint = body["endpoint"]
        if (
            not isinstance(body["authority_manifest_hash"], str)
            or not HASH.match(body["authority_manifest_hash"])
            or not isinstance(body["home"], str)
            or not ADDRESS.match(body["home"])
            or not (
                endpoint is None
                or (
                    _text(endpoint, 512)
                    and endpoint.startswith(("http://", "https://"))
                )
            )
        ):
            raise MembershipError("membership_record_invalid")
        return
    if not _uuid(body["removal_id"]):
        raise MembershipError("membership_record_invalid")


def _shape(record: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    if (
        not isinstance(record, Mapping)
        or set(record) != {"record", "signatures"}
        or not isinstance(record["signatures"], Mapping)
    ):
        raise MembershipError("membership_record_invalid")
    body = record["record"]
    _check_body(body)
    signatures = dict(record["signatures"])
    if not set(signatures) <= {"steward", "co_signer"}:
        raise MembershipError("membership_record_invalid")
    # A steward signs with Ed25519 ({kid, signature}) or with a passkey
    # assertion over a batch ({kid, webauthn}, §3.1).
    for name, shapes in (
        ("steward", ({"kid", "signature"}, {"kid", "webauthn"})),
        ("co_signer", ({"embodiment_id", "signature"},)),
    ):
        value = signatures.get(name)
        if value is not None and (
            not isinstance(value, Mapping) or set(value) not in shapes
        ):
            raise MembershipError("membership_record_invalid")
    return dict(body), signatures


_SCHEMA = """
CREATE TABLE IF NOT EXISTS membership_record (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  record_id TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  tribe_ref TEXT NOT NULL,
  raw BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS membership_adoption (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  receipt BLOB NOT NULL
);
"""


def _rank(record: Any) -> int:
    """Dependency order of a record; unknown ones last."""
    try:
        return ORDER.index(record["record"]["schema"])
    except (KeyError, TypeError, ValueError):
        return len(ORDER)


class MembershipRegistry:
    """Adopted tribe membership on this host, per tribe, with receipts.

    `steward` is the pinned steward key: raw Ed25519 bytes (or b64url) or a
    passkey descriptor (§3.1). `pinned` are this host's own
    policies, adopted first and never replaced. `author_keys(being)` returns
    the active body signing keys of a being this host trusts; it verifies
    co-signatures. `signer` signs adoption receipts (the host mailbox key).
    """

    def __init__(
        self,
        path: Path | None,
        *,
        steward: Any,
        pinned: list[Mapping[str, Any]] = (),  # type: ignore[assignment]
        author_keys: Callable[[str], Mapping[str, bytes]] | None = None,
        signer: Signer | None = None,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.steward = steward_key(steward)
        self.kid = self.steward.kid
        # The steward's credential set (§3.2): the pinned key plus adopted
        # additions minus adopted retirements. Any active one signs.
        self._active_keys: dict[str, StewardKey] = {self.kid: self.steward}
        # Every key ever adopted: records verified at adoption stay valid
        # after their key is retired (restart re-verification).
        self._known_keys: dict[str, StewardKey] = {self.kid: self.steward}
        self.author_keys = author_keys or (lambda being: {})
        self.signer = signer
        self.clock = clock or (lambda: 0)
        self._lock = threading.RLock()
        self._policies: dict[str, dict[str, Any]] = {}
        self._admissions: dict[str, dict[str, Any]] = {}
        self._removals: dict[str, dict[str, Any]] = {}
        self._raw: dict[str, dict[str, Any]] = {}
        self._db: sqlite3.Connection | None = None
        if path is not None:
            self._db = sqlite3.connect(
                Path(path), isolation_level=None, timeout=30, check_same_thread=False
            )
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.executescript(_SCHEMA)
        if self._db is not None:
            rows = self._db.execute(
                "SELECT raw FROM membership_record ORDER BY seq"
            ).fetchall()
            self._load([json.loads(raw) for (raw,) in rows])
        # The host's own policies: identical ones are already held, a
        # different policy for a pinned tribe is a configuration conflict.
        self.pin(list(pinned))

    def _load(self, records: list[dict[str, Any]]) -> None:
        """Hold again what this host adopted, in the order it adopted it.

        Integrity on restart: the steward signature is re-verified; a
        co-signature was verified at adoption time (its body may have retired
        since without undoing the admission). A record signed again (§4) may be
        signed with a key added after it, so one that does not verify yet waits
        for the others.
        """
        pending = records
        while pending:
            retry = []
            for record in pending:
                try:
                    body, _ = self._verify(record, at_adoption=False)
                except MembershipError as error:
                    retry.append(record)
                    refused = error
                    continue
                self._remember(record, body)
            if len(retry) == len(pending):
                raise refused
            pending = retry
        # Which keys sign now depends on the order of adoption alone.
        self._active_keys = {self.kid: self.steward}
        self._raw = {}
        for record in records:
            self._remember(record, record["record"])

    def pin(self, policies: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
        """Adopt this host's own policies (from its signed application)."""
        receipts = []
        for record in policies:
            body, _ = _shape(record)
            if body["schema"] != POLICY_SCHEMA:
                raise MembershipError("membership_record_invalid")
            receipt = self.adopt(record, source="pinned")
            if receipt is not None:
                receipts.append(receipt)
        return receipts

    def close(self) -> None:
        if self._db is not None:
            self._db.close()

    def named_co_signers(self, policies: list[Mapping[str, Any]]) -> set[str]:
        """Co-signer beings named by steward-signed policies (steward check only).

        Used before pinning, to anchor a co-signer's published authority on a
        host that does not trust it yet. The co-signature itself is verified
        later, when the policy is pinned with that authority.
        """
        named = set()
        for record in policies:
            body, signatures = _shape(record)
            steward = signatures.get("steward")
            # The pinned key also counts once retired: policies are read before
            # any key change, and a host restarts with the same application.
            keys = {self.kid: self.steward, **self._active_keys}
            key = None if steward is None else keys.get(steward["kid"])
            if (
                body["schema"] != POLICY_SCHEMA
                or body["steward_kid"] != self.kid
                or key is None
                or not key.verify(POLICY_SCHEMA, body, steward)
            ):
                raise MembershipError("membership_admission_unsigned")
            if body["co_signer_being_ref"] is not None:
                named.add(body["co_signer_being_ref"])
        return named

    def arrival(
        self, policies: list[Mapping[str, Any]], records: list[Mapping[str, Any]]
    ) -> tuple[dict[str, list[str]], dict[str, str]]:
        """What a host that starts from here could not adopt: (pending, refused).

        The one check of `prepare`, and of `check` and `retire` in
        `daimon_matrix.steward_passkey` (§2.2). On an empty registry it answers
        for a host that starts from the pinned key, and asks that every signer
        is active today. It helps whoever publishes; it does not certify what
        another host, with its own past, has adopted or will adopt.

        `pending` names the records whose only defect is a signer not active any
        more (`steward`, `co_signer`): the same text can be signed again.
        `refused` names the others, with the code. Each record goes through
        adoption itself, on a copy in memory that sets the first defect aside, so
        everything pending is named at once. Nothing is adopted here.
        """
        probe = _SignatureProbe(
            None, steward=self.steward.published(), author_keys=self.author_keys
        )
        for held in self.records():
            probe._remember(held, held["record"])
        refused: dict[str, str] = {}
        # What `pin` and then `adopt_all` would read.
        offered = sorted([*policies, *records[:MAX_RECORDS]], key=_rank)
        waiting = offered
        while waiting:
            retry = []
            refused = {}
            for record in waiting:
                try:
                    probe.adopt(record)
                except MembershipError as error:
                    retry.append(record)
                    refused[self._name(record)] = error.code
            if len(retry) == len(waiting):
                break
            waiting = retry
        pending: dict[str, list[str]] = {}
        holds: set[str] = set()
        for record in offered:
            name = self._name(record)
            if name in self._raw or name not in probe._raw:
                continue
            try:
                signers = probe._not_active(record)
            except MembershipError:
                continue
            if signers:
                pending.setdefault(name, list(signers))
            else:
                holds.add(name)  # Perhaps next to another proof that does not.
        return {k: v for k, v in pending.items() if k not in holds}, refused

    def _name(self, record: Any) -> str:
        try:
            return self._record_id(_shape(record)[0])
        except MembershipError:
            return "unreadable record"

    def _not_active(self, record: Mapping[str, Any]) -> tuple[str, ...]:
        """The signers of this proof that are not active; raises if it is invalid.

        The adoption verifier answers, with the policies held here and the keys
        active here. Only this proof is judged: a defect in another record this
        one depends on is that record's.
        """
        body, _ = _shape(record)
        judge = _SignatureProbe(
            None, steward=self.steward.published(), author_keys=self.author_keys
        )
        judge._policies = dict(self._policies)
        if body["schema"] != POLICY_SCHEMA:
            # A policy is read before any key change: only the pinned key signs it.
            judge._active_keys = dict(self._active_keys)
            judge._known_keys = dict(self._known_keys)
        if body["schema"] == CREDENTIAL_SCHEMA:
            target = steward_key(body["credential"])
            if body["action"] == "add":
                # A key never vouches for itself: alone, it needs the co-signer.
                judge._active_keys.pop(target.kid, None)
                judge._known_keys.pop(target.kid, None)
            else:
                judge._active_keys[target.kid] = target
        judge._verify(record)
        return judge.inactive

    def _holds_today(self, record: Mapping[str, Any]) -> bool:
        """Whether this proof of a record is valid and by active signers alone."""
        try:
            return not self._not_active(record)
        except MembershipError:
            return False

    # -- verification -------------------------------------------------

    def _verify(
        self, record: Mapping[str, Any], *, at_adoption: bool = True
    ) -> tuple[dict[str, Any], str]:
        body, signatures = _shape(record)
        schema = body["schema"]
        if schema == CREDENTIAL_SCHEMA:
            return self._verify_credential(record, body, signatures, at_adoption)
        steward = signatures.get("steward")
        key = None if steward is None else self._steward_key(steward, at_adoption)
        if key is None or not key.verify(schema, body, steward):
            raise MembershipError(
                "membership_removal_not_steward"
                if schema == REMOVAL_SCHEMA
                else "membership_admission_unsigned"
            )
        if schema == REMOVAL_SCHEMA:
            # Removal is the steward's alone: any other signature is refused.
            if "co_signer" in signatures:
                raise MembershipError("membership_removal_not_steward")
            return body, record_digest(record)
        if schema == POLICY_SCHEMA:
            if body["steward_kid"] != self.kid:
                raise MembershipError("membership_admission_unsigned")
            co_being = body["co_signer_being_ref"]
        else:
            policy = self._policies.get(body["tribe_ref"])
            if policy is None:
                raise MembershipError("membership_policy_unknown")
            co_being = policy["co_signer_being_ref"]
        co = signatures.get("co_signer")
        if co_being is None:
            if co is not None:
                raise MembershipError("membership_record_invalid")
        elif co is None:
            raise MembershipError("membership_admission_unsigned")
        elif at_adoption:
            self._verify_co_signature(
                co_being, co, schema, body, "membership_admission_unsigned"
            )
        return body, record_digest(record)

    def _verify_co_signature(
        self,
        being_ref: str,
        entry: Mapping[str, Any],
        schema: str,
        body: Mapping[str, Any],
        code: str,
    ) -> None:
        active = dict(self.author_keys(being_ref))
        public = active.get(entry["embodiment_id"])
        if public is None and active:
            raise InactiveCoSignature(code)
        if not _verified(public, schema, body, entry["signature"]):
            raise MembershipError(code)

    def _steward_key(
        self, entry: Mapping[str, Any], at_adoption: bool
    ) -> StewardKey | None:
        keys = self._active_keys if at_adoption else self._known_keys
        kid = entry.get("kid")
        return keys.get(kid) if isinstance(kid, str) else None

    def _verify_credential(
        self,
        record: Mapping[str, Any],
        body: dict[str, Any],
        signatures: dict[str, Any],
        at_adoption: bool,
    ) -> tuple[dict[str, Any], str]:
        """A steward credential change (§3.2).

        Accepted when signed by an active steward key, or jointly: the added
        key's own signature (possession) plus the co-signer of the tribe's
        policy (Nicolás and CompAII together, §3.3).
        """
        if body["steward_kid"] != self.kid:
            raise MembershipError("membership_steward_unknown")
        target = steward_key(body["credential"])
        policy = self._policies.get(body["tribe_ref"])
        if policy is None:
            raise MembershipError("membership_policy_unknown")
        steward = signatures.get("steward")
        co = signatures.get("co_signer")
        if steward is None:
            raise MembershipError("membership_steward_unsigned")
        key = self._steward_key(steward, at_adoption)
        joint = False
        if key is None and body["action"] == "add" and steward["kid"] == target.kid:
            key, joint = target, True
        if key is None or not key.verify(CREDENTIAL_SCHEMA, body, steward):
            raise MembershipError("membership_steward_unsigned")
        co_being = policy["co_signer_being_ref"]
        if joint and (co_being is None or co is None):
            raise MembershipError("membership_steward_unsigned")
        if co is not None:
            if co_being is None:
                raise MembershipError("membership_record_invalid")
            if at_adoption:
                self._verify_co_signature(
                    co_being, co, CREDENTIAL_SCHEMA, body, "membership_steward_unsigned"
                )
        if at_adoption:
            if body["action"] == "add" and target.kid in self._known_keys:
                raise MembershipError("membership_record_conflict")
            if body["action"] == "retire":
                if target.kid not in self._active_keys:
                    raise MembershipError("membership_steward_unknown")
                if len(self._active_keys) <= 1:
                    # The steward always keeps one key that can sign.
                    raise MembershipError("membership_steward_last_key")
        return body, record_digest(record)

    def _remember(self, record: Mapping[str, Any], body: dict[str, Any]) -> None:
        schema = body["schema"]
        if schema == CREDENTIAL_SCHEMA:
            target = steward_key(body["credential"])
            if body["action"] == "add":
                self._active_keys[target.kid] = target
                self._known_keys[target.kid] = target
            else:
                self._active_keys.pop(target.kid, None)
            self._raw[self._record_id(body)] = dict(record)
        elif schema == POLICY_SCHEMA:
            self._policies[body["tribe_ref"]] = body
            self._raw["policy:" + body["tribe_ref"]] = dict(record)
        elif schema == ADMISSION_SCHEMA:
            self._admissions[body["admission_id"]] = body
            self._raw["admission:" + body["admission_id"]] = dict(record)
        else:
            self._removals[body["admission_id"]] = body
            self._raw["removal:" + body["admission_id"]] = dict(record)

    @staticmethod
    def _record_id(body: Mapping[str, Any]) -> str:
        schema = body["schema"]
        if schema == POLICY_SCHEMA:
            return "policy:" + str(body["tribe_ref"])
        if schema == CREDENTIAL_SCHEMA:
            kid = steward_key(body["credential"]).kid
            return f"credential:{body['action']}:{kid}"
        if schema == ADMISSION_SCHEMA:
            return "admission:" + str(body["admission_id"])
        return "removal:" + str(body["admission_id"])

    # -- adoption -----------------------------------------------------

    def adopt(
        self, record: Mapping[str, Any], *, source: str = ""
    ) -> dict[str, Any] | None:
        """Verify and keep one record; its receipt, or None when already held.

        A record is its text; the signatures prove it. The first text adopted
        under an id is final. Its proof is replaced only when a host that
        arrives today would refuse the one held and accept this one: nothing
        else about the record, the roster or the steward's keys changes.
        """
        with self._lock:
            body, _ = _shape(record)
            record_id = self._record_id(body)
            held = self._raw.get(record_id)
            if held is not None and held["record"] == body:
                if (
                    record_digest(held) == record_digest(record)
                    or self._holds_today(held)
                    or not self._holds_today(record)
                ):
                    return None
                digest = record_digest(record)
            else:
                body, digest = self._verify(record)
                if held is not None:
                    raise MembershipError(
                        "membership_policy_conflict"
                        if body["schema"] == POLICY_SCHEMA
                        else "membership_record_conflict"
                    )
            if held is not None:
                pass  # The same decision, adopted already.
            elif len(self._raw) >= MAX_RECORDS:
                raise MembershipError("membership_registry_full")
            elif body["schema"] == ADMISSION_SCHEMA:
                if self.is_member(body["being_ref"], body["tribe_ref"]):
                    raise MembershipError("membership_already_active")
            elif body["schema"] == REMOVAL_SCHEMA:
                admitted = self._admissions.get(body["admission_id"])
                if admitted is None:
                    # Retryable: the admission has not reached this host yet.
                    raise MembershipError("membership_admission_unknown")
                if (admitted["tribe_ref"], admitted["being_ref"]) != (
                    body["tribe_ref"],
                    body["being_ref"],
                ):
                    raise MembershipError("membership_record_invalid")
            receipt_body = {
                "schema": ADOPTION_SCHEMA,
                "record_id": record_id,
                "record_schema": body["schema"],
                "tribe_ref": body["tribe_ref"],
                "being_ref": body.get("being_ref"),
                "record_sha256": digest,
                "source": source[:512],
                "adopted_at_ms": int(self.clock()),
            }
            if held is not None:
                # The proof this decision was first adopted with is kept here.
                receipt_body["replaces"] = {
                    "record_sha256": record_digest(held),
                    "signatures": held["signatures"],
                }
            receipt: dict[str, Any] = {"receipt": receipt_body}
            if self.signer is not None:
                receipt["signature"] = _signature(
                    self.signer, ADOPTION_SCHEMA, receipt_body
                )
            if self._db is not None:
                self._db.execute("BEGIN IMMEDIATE")
                try:
                    self._db.execute(
                        "INSERT INTO membership_record"
                        " (record_id, kind, tribe_ref, raw) VALUES (?, ?, ?, ?)"
                        " ON CONFLICT (record_id) DO UPDATE SET raw = excluded.raw",
                        (
                            record_id,
                            body["schema"],
                            body["tribe_ref"],
                            canonical_bytes(dict(record)),
                        ),
                    )
                    self._db.execute(
                        "INSERT INTO membership_adoption (receipt) VALUES (?)",
                        (canonical_bytes(receipt),),
                    )
                except BaseException:
                    self._db.execute("ROLLBACK")
                    raise
                self._db.execute("COMMIT")
            if held is None:
                self._remember(record, body)
            else:
                self._raw[record_id] = dict(record)
            return receipt

    def adopt_all(
        self, records: Any, *, source: str = ""
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Adopt a peer's publication in dependency order; (receipts, refusals)."""
        if not isinstance(records, list):
            return [], ["membership_record_invalid"]
        receipts, refused = self.adopt_each(records, source=source)
        return receipts, [code for _, code in refused]

    def adopt_each(
        self, records: list[Any], *, source: str = ""
    ) -> tuple[list[dict[str, Any]], list[tuple[str, str]]]:
        """`adopt_all`, naming each record this host could not adopt."""
        receipts: list[dict[str, Any]] = []
        refused = [
            (self._name(record), "membership_publication_too_long")
            for record in records[MAX_RECORDS : MAX_RECORDS + 1]
        ]

        pending = sorted(records[:MAX_RECORDS], key=_rank)
        while pending:
            # A record signed by a credential added in the same publication
            # verifies on the next pass; stop when a pass adopts nothing.
            retry: list[Any] = []
            codes: list[tuple[str, str]] = []
            for record in pending:
                try:
                    receipt = self.adopt(record, source=source)
                except MembershipError as error:
                    retry.append(record)
                    codes.append((self._name(record), error.code))
                    continue
                if receipt is not None:
                    receipts.append(receipt)
            if len(retry) == len(pending) or not retry:
                refused.extend(codes)
                break
            pending = retry
        return receipts, refused

    # -- reading ------------------------------------------------------

    def _active(self) -> list[dict[str, Any]]:
        return [
            body
            for admission_id, body in self._admissions.items()
            if admission_id not in self._removals
        ]

    def is_member(self, being_ref: str, tribe_ref: str) -> bool:
        with self._lock:
            return any(
                body["being_ref"] == being_ref and body["tribe_ref"] == tribe_ref
                for body in self._active()
            )

    def members(self, tribe_ref: str) -> list[dict[str, Any]]:
        """Active admissions of one tribe, one per being, sorted by being."""
        with self._lock:
            rows = [
                dict(body) for body in self._active() if body["tribe_ref"] == tribe_ref
            ]
        return sorted(rows, key=lambda row: row["being_ref"])

    def tribes_of(self, being_ref: str) -> list[str]:
        with self._lock:
            return sorted(
                {b["tribe_ref"] for b in self._active() if b["being_ref"] == being_ref}
            )

    def anchors(self, being_ref: str) -> set[str]:
        """Authority manifest hashes pinned by this being's active admissions."""
        with self._lock:
            return {
                b["authority_manifest_hash"]
                for b in self._active()
                if b["being_ref"] == being_ref
            }

    def admission_of(self, being_ref: str, tribe_ref: str) -> dict[str, Any] | None:
        with self._lock:
            for body in self._active():
                if body["being_ref"] == being_ref and body["tribe_ref"] == tribe_ref:
                    return dict(body)
        return None

    def beings_at(self, address: str, tribe_ref: str) -> set[str]:
        """Beings an admission to this tribe ever gave this home, removed or not."""
        with self._lock:
            return {
                b["being_ref"]
                for b in self._admissions.values()
                if b["home"] == address and b["tribe_ref"] == tribe_ref
            }

    def homes(self, tribe_ref: str) -> dict[str, str]:
        """being_ref -> home mailbox address of every member of one tribe."""
        return {row["being_ref"]: row["home"] for row in self.members(tribe_ref)}

    def endpoints(self) -> dict[str, str]:
        """home address -> intake endpoint hint, across every active admission."""
        with self._lock:
            return {
                b["home"]: b["endpoint"]
                for b in self._active()
                if isinstance(b["endpoint"], str)
            }

    def hosts(self) -> list[tuple[str, str, str | None]]:
        """(being_ref, home, endpoint) of every active admission.

        A being admitted to several tribes may give each a different endpoint.
        """
        with self._lock:
            rows = {(b["being_ref"], b["home"], b["endpoint"]) for b in self._active()}
        return sorted(rows, key=lambda row: (row[1], row[2] or "", row[0]))

    def steward_keys(self) -> list[StewardKey]:
        """The steward's active keys (pinned first, then additions by kid)."""
        with self._lock:
            rest = sorted(k for k in self._active_keys if k != self.kid)
            keys = [self._active_keys[k] for k in rest]
            if self.kid in self._active_keys:
                keys.insert(0, self._active_keys[self.kid])
            return keys

    def policy(self, tribe_ref: str) -> dict[str, Any] | None:
        with self._lock:
            found = self._policies.get(tribe_ref)
        return None if found is None else dict(found)

    def records(self) -> list[dict[str, Any]]:
        """Every adopted record, as published to peers (dependency order)."""
        with self._lock:
            values = list(self._raw.values())
        return sorted(
            values,
            key=lambda r: (
                ORDER.index(r["record"]["schema"]),
                self._record_id(r["record"]),
            ),
        )

    def receipts(self) -> list[dict[str, Any]]:
        if self._db is None:
            return []
        return [
            json.loads(raw)
            for (raw,) in self._db.execute(
                "SELECT receipt FROM membership_adoption ORDER BY seq"
            ).fetchall()
        ]


class _SignatureProbe(MembershipRegistry):
    """Adoption in memory that notes a signer that is not active and goes on."""

    inactive: tuple[str, ...] = ()

    def _steward_key(
        self, entry: Mapping[str, Any], at_adoption: bool
    ) -> StewardKey | None:
        key = super()._steward_key(entry, at_adoption)
        if key is None:
            key = super()._steward_key(entry, False)
            if key is not None:
                self.inactive = (*self.inactive, "steward")
        return key

    def _verify_co_signature(self, *args: Any) -> None:
        try:
            super()._verify_co_signature(*args)
        except InactiveCoSignature:
            self.inactive = (*self.inactive, "co_signer")
