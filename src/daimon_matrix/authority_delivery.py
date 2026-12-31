"""Deliver and verify the public signed chain of a being's own bodies.

A body that was away may still name an earlier manifest. Its sibling refuses
the call as before, but a caller whose envelope signature proves that it is, or
was, a body of this being receives the public chain from the manifest it named
to the current one. Anyone else keeps the empty refusal.

The chain is public history: manifests, control artifacts and credentials, with
no private key. Its integrity comes from the holders' signatures inside it, not
from the channel or from the body that hands it over. Receiving it changes
nothing by itself: the receiver verifies that it extends exactly what it already
holds, retains it, and applies it while its runtime is stopped
(``operator_runtime_upgrade apply-authority-update``). A body that finds its own
retirement in a verified chain never applies it; it stops serving.

A chain that enrolls bodies also says where the sending body reaches them. That
address is a route and no authority: envelopes stay sealed to the credential the
holders signed, so a wrong one reaches nobody. It never replaces an address the
receiver already has.
"""

from __future__ import annotations

import copy
import fcntl
import hashlib
import json
import os
import sqlite3
import stat
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal

from .authority_epochs import EMBODIMENT_RETIREMENT_SCHEMA
from .canonical import canonical_bytes

CHAIN_SCHEMA: Final = "dm.we.authority-chain/v1"
CHAIN_CONTENT_TYPE: Final = "application/vnd.daimon.authority-chain+jcs"
MAX_CHAIN_BYTES: Final = 3 * 1024 * 1024
PENDING_FILENAME: Final = "authority-update.json"
AUTHORITY_FIELDS: Final = (
    "manifest",
    "control_artifacts",
    "control_head",
    "credentials",
    "incarnations",
)
MAX_BUNDLE_BYTES: Final = 4 * 1024 * 1024


class AuthorityChainError(ValueError):
    """The offered chain is malformed, unlinked, or not applicable here."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ReceivedChain:
    """One verified descendant of the receiver's exact current authority."""

    state: Literal["current", "update", "retired"]
    candidate: Mapping[str, Any] | None = None


def _active(manifest: Mapping[str, Any]) -> set[str]:
    return {
        row["embodiment_id"]
        for row in manifest["embodiments"]
        if row["status"] == "active"
    }


def _routes(bundle: Mapping[str, Any], index: int) -> list[dict[str, Any]]:
    """Where this body reaches the ones enrolled since history entry ``index``."""
    peer = bundle.get("peer_transport")
    if not isinstance(peer, Mapping):
        return []
    added = _active(bundle["manifest"]) - _active(
        bundle["authority_history"][index]["manifest"]
    )
    return [
        copy.deepcopy(dict(row))
        for row in peer["targets"]
        if row["embodiment_id"] in added
    ]


def _with_routes(
    targets: list[Any], active: set[str], routes: Any
) -> list[Mapping[str, Any]]:
    """The receiver's own peers, plus a route for each one it had none for."""
    kept = [row for row in targets if row["embodiment_id"] in active]
    known = {row["embodiment_id"] for row in kept}
    used = {row["endpoint"] for row in kept}
    offered = routes if isinstance(routes, list) else []
    for row in offered:
        if (
            isinstance(row, Mapping)
            and isinstance(row.get("embodiment_id"), str)
            and isinstance(row.get("endpoint"), str)
            and row["embodiment_id"] in active - known
            and row["endpoint"] not in used
        ):
            kept.append(copy.deepcopy(dict(row)))
            known.add(row["embodiment_id"])
            used.add(row["endpoint"])
    return sorted(kept, key=lambda row: row["embodiment_id"])


def chain_document(bundle: Mapping[str, Any], index: int) -> bytes | None:
    """The public suffix from history entry ``index`` to the current manifest.

    ``None`` when it does not fit one refusal: the caller then sees the ordinary
    empty refusal and needs the owner's existing manual procedure.
    """
    value = {
        "schema": CHAIN_SCHEMA,
        "being_ref": bundle["manifest"]["being_ref"],
        "authority": {key: bundle[key] for key in AUTHORITY_FIELDS},
        "history": bundle["authority_history"][index:],
    }
    routes = _routes(bundle, index)
    if routes:
        value["routes"] = routes
    raw = canonical_bytes(value)
    return raw if len(raw) <= MAX_CHAIN_BYTES else None


def _parse(raw: bytes, code: str) -> Mapping[str, Any]:
    try:
        value = json.loads(raw)
        if not isinstance(value, Mapping) or canonical_bytes(value) != raw:
            raise AuthorityChainError(code)
    except (UnicodeDecodeError, ValueError, RecursionError) as exception:
        raise AuthorityChainError(code) from exception
    return value


def verify_chain(raw: bytes, bundle: Mapping[str, Any]) -> ReceivedChain:
    """Verify a chain against the receiver's own signed bundle; change nothing.

    The first epoch must be exactly the receiver's current manifest under its
    current control state, and the control artifacts must extend its own. Every
    transition signature is then checked from there, together with the
    receiver's complete history, as at an ordinary runtime start.
    """
    from .operator_messaging import public_authority_history
    from .operator_rebirth import (
        AUTHORITY_SCHEMA,
        RebirthError,
        _validate_runtime_peer_transport,
        authority_from_runtime_bundle,
    )

    rejected = "authority_chain_rejected"
    if not 1 <= len(raw) <= MAX_CHAIN_BYTES:
        raise AuthorityChainError(rejected)
    value = _parse(raw, rejected)
    try:
        if (
            set(value) - {"routes"} != {"schema", "being_ref", "authority", "history"}
            or value["schema"] != CHAIN_SCHEMA
            or value["being_ref"] != bundle["manifest"]["being_ref"]
            or set(value["authority"]) != set(AUTHORITY_FIELDS)
            or value["authority"]["manifest"]["being_ref"] != value["being_ref"]
            or not isinstance(value["history"], list)
        ):
            raise AuthorityChainError(rejected)
        authority, history = value["authority"], value["history"]
        if authority["manifest"] == bundle["manifest"]:
            return ReceivedChain("current")
        controls = bundle["control_artifacts"]
        if (
            not history
            or history[0]["manifest"] != bundle["manifest"]
            or authority["control_artifacts"][: len(controls)] != controls
        ):
            raise AuthorityChainError(rejected)
        verified = public_authority_history(
            {"schema": AUTHORITY_SCHEMA, **authority}, history
        )
        own = authority_from_runtime_bundle(bundle)
        anchor = verified.historical[0]
        if (
            anchor.manifest.digest != own.manifest.digest
            or anchor.state.head != own.state.head
            or any(
                getattr(anchor, field).get(key) != artifact
                for field in ("credentials", "incarnations")
                for key, artifact in getattr(own, field).items()
            )
        ):
            raise AuthorityChainError(rejected)
        origin = bundle["local_origin"]
        rows = [
            row
            for row in authority["manifest"]["embodiments"]
            if row["embodiment_id"] == origin["embodiment_id"]
        ]
        if not any(row["status"] == "active" for row in rows):
            # Only the holders' signed transition retires a body.
            if any(
                entry["successor"].get("schema") == EMBODIMENT_RETIREMENT_SCHEMA
                and origin["embodiment_id"]
                in {
                    item["body"]["embodiment_id"]
                    for item in entry["successor"]["revocations"]
                }
                for entry in history
            ):
                return ReceivedChain("retired")
            raise AuthorityChainError(rejected)
        candidate = copy.deepcopy(dict(bundle))
        candidate.update({key: copy.deepcopy(authority[key]) for key in authority})
        candidate["authority_history"].extend(copy.deepcopy(history))
        verified.validate_origin(origin, require_active=True)
        peer = candidate.get("peer_transport")
        if isinstance(peer, dict):
            active = _active(authority["manifest"]) - {origin["embodiment_id"]}
            peer["targets"] = _with_routes(peer["targets"], active, value.get("routes"))
            try:
                _validate_runtime_peer_transport(
                    candidate,
                    authority_from_runtime_bundle(candidate),
                    exact_targets=True,
                )
            except (AttributeError, KeyError, RebirthError, TypeError) as exception:
                # No usable address for a body that the chain enrolls.
                raise AuthorityChainError(
                    "authority_update_needs_endpoint"
                ) from exception
        if authority_from_runtime_bundle(candidate).manifest.digest != (
            verified.manifest.digest
        ):
            raise AuthorityChainError(rejected)
        return ReceivedChain("update", candidate)
    except AuthorityChainError:
        raise
    except (
        AttributeError,
        IndexError,
        KeyError,
        RuntimeError,
        TypeError,
        ValueError,
    ) as exception:
        raise AuthorityChainError(rejected) from exception


def read_bundle(root: Path) -> Mapping[str, Any]:
    raw = _read_private(Path(root) / "runtime.json", MAX_BUNDLE_BYTES)
    if raw is None:
        raise AuthorityChainError("authority_update_bundle_missing")
    return _parse(raw, "authority_update_bundle_rejected")


def _read_private(path: Path, maximum: int) -> bytes | None:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077
        ):
            raise AuthorityChainError("authority_update_unsafe_file")
        raw = stream.read(maximum + 1)
    if len(raw) > maximum:
        raise AuthorityChainError("authority_update_too_large")
    return raw


def read_pending(root: Path) -> bytes | None:
    return _read_private(Path(root) / PENDING_FILENAME, MAX_CHAIN_BYTES)


def discard_pending(root: Path) -> None:
    (Path(root) / PENDING_FILENAME).unlink(missing_ok=True)
    _sync_directory(Path(root))


def _sync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _retain(root: Path, raw: bytes) -> None:
    path = root / PENDING_FILENAME
    if _read_private(path, MAX_CHAIN_BYTES) == raw:
        return
    temporary = root / f".{PENDING_FILENAME}.{os.urandom(6).hex()}"
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    _sync_directory(root)


@contextmanager
def _delivery_lock(root: Path) -> Iterator[None]:
    """One delivery at a time per runtime root; adds no file to the tree."""
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def _extends(raw: bytes, retained: bytes, applied: Mapping[str, Any]) -> bool:
    """Whether ``raw`` verifiably continues ``retained``.

    ``applied`` is the bundle that the retained chain leads to. The rest of the
    offered chain must verify from there; a count of epochs proves nothing.
    """
    value = json.loads(raw)
    known = json.loads(retained)["history"]
    if value["history"][: len(known)] != known:
        return False
    rest = canonical_bytes({**value, "history": value["history"][len(known) :]})
    try:
        return verify_chain(rest, applied).state == "update"
    except AuthorityChainError:
        return False


def receive_chain(root: Path, raw: bytes) -> str:
    """Verify an offered chain and retain it for the next stopped start.

    Returns the fixed result code of the call that was refused. An invalid
    chain changes nothing, not even an update retained earlier. Siblings can be
    behind each other, so arrival order decides nothing: a verified retirement
    stays whatever arrives later, and a retained update is replaced only by the
    retirement of this body or by a chain that extends it.
    """
    root = Path(root)
    with _delivery_lock(root):
        bundle = read_bundle(root)
        try:
            retained = read_pending(root)
            held = verify_chain(retained, bundle) if retained is not None else None
        except AuthorityChainError:
            retained = held = None
        if held is not None and held.state == "retired":
            return "embodiment_retired"
        received = verify_chain(raw, bundle)
        if received.state == "retired":
            _retain(root, raw)
            return "embodiment_retired"
        # "current": the live tree already moved on; this process still serves
        # the old one.
        if received.state == "update" and (
            retained is None
            or held is None
            or held.candidate is None
            or _extends(raw, retained, held.candidate)
        ):
            _retain(root, raw)
        return "authority_update_pending"


def siblings_heard(root: Path, manifest_hash: str) -> dict[str, int]:
    """Read-only: siblings that already hold ``manifest_hash`` or a later epoch.

    A peer request is answered only after its signature verified under this body's
    current manifest, and the answer is kept. So an answer sealed for a sibling
    under an epoch proves that the sibling held it. Values are the time of the
    first such answer.
    """
    root = Path(root)
    bundle = read_bundle(root)
    epochs = [
        hashlib.sha256(canonical_bytes(manifest)).hexdigest()
        for manifest in (
            *(entry["manifest"] for entry in bundle["authority_history"]),
            bundle["manifest"],
        )
    ]
    if manifest_hash not in epochs:
        raise AuthorityChainError("authority_epoch_unknown")
    accepted = set(epochs[epochs.index(manifest_hash) :])
    path = root / bundle["peer_transport"]["exchange_filename"]
    heard: dict[str, int] = {}
    if not path.exists():
        return heard
    database = sqlite3.connect(f"{path.absolute().as_uri()}?mode=ro", uri=True)
    try:
        for (raw,) in database.execute(
            "SELECT response FROM peer_exchanges WHERE state='responded'"
        ):
            answer = json.loads(raw)
            if answer["manifest_hash"] in accepted:
                sibling, at_ms = (
                    answer["recipient"]["embodiment_id"],
                    answer["issued_at_ms"],
                )
                heard[sibling] = min(at_ms, heard.get(sibling, at_ms))
    finally:
        database.close()
    return heard


def pending_status(root: Path) -> dict[str, Any]:
    """Read-only: what a retained chain says about this body, verified again."""
    schema = "dm.operator.authority-update-status/v1"
    raw = read_pending(root)
    if raw is None:
        return {"schema": schema, "state": "none"}
    try:
        state = verify_chain(raw, read_bundle(root)).state
    except AuthorityChainError as exception:
        return {"schema": schema, "state": "rejected", "code": exception.code}
    return {"schema": schema, "state": state}


__all__ = [
    "CHAIN_CONTENT_TYPE",
    "CHAIN_SCHEMA",
    "MAX_CHAIN_BYTES",
    "PENDING_FILENAME",
    "AuthorityChainError",
    "ReceivedChain",
    "chain_document",
    "discard_pending",
    "pending_status",
    "read_bundle",
    "read_pending",
    "receive_chain",
    "siblings_heard",
    "verify_chain",
]
