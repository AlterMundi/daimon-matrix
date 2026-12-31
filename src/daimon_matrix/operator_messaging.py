"""Trusted operator provisioning of an external signed messaging application.

Provisioning, publication and disclosure signing here are trusted-owner
operations. Never expose them or the password descriptor to autonomous/model
tools. The daemon only verifies; it cannot renew, re-publish or sign enrollment.

Publication is a mandatory signed metadata pointer. Renewal changes that pointer
atomically while all stores and keys remain at their original paths. Run the CLI
with the daemon stopped: it takes the same runtime lock and reads the password
once. A published durability error is NOT a rollback: preserve the directory,
inspect diagnostics for its exact application_sha256, then use recover with
--expected-application-sha256. Neither recovery nor loading initializes stores.
"""

from __future__ import annotations

import copy
import ctypes
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from types import FrameType
from typing import Any, cast

from .authority_epochs import RootHistoryAuthority
from .canonical import canonical_bytes
from .local_api import create_messaging_capability
from .messaging_config import (
    APPLICATION_SCHEMA,
    APPLICATION_SCHEMA_V3,
    APPLICATION_SCHEMA_V4,
    MessagingConfigError,
    _capability_journal_names,
    _capability_state_chain,
    _compose,
    _directory,
    _public_identity,
    _read_publication,
    _read_verified_publication,
    _validate_store_schema,
    application_routes,
    capability_state_record,
    config_digest,
    create_binding,
    load_application,
    protected_read,
    read_capability_state,
    read_document,
    read_publication,
    validate_shape,
    verify_binding,
    verify_binding_within_history,
    verify_public_binding,
    verify_visibility_participant,
)
from .messaging_store import MessagingInboxStore
from .native_egress import (
    VISIBILITY_SCHEMA_VERSION,
    MandatoryEgressController,
    closed_visibility,
    load_owner_visibility_file,
)
from .operator_rebirth import (
    AUTHORITY_SCHEMA,
    authority_from_document,
    authority_from_runtime_bundle,
)
from .runtime import HostedRuntime, VisibilityFactory, VisibilityFactoryContext
from .service import MESSAGING_METHODS
from .weave import BeingManifest, RootAuthority


def _application_authorities(
    application: Mapping[str, Any],
) -> dict[str, RootAuthority]:
    """Index one application's pinned authorities by being, rejecting duplicates."""

    authorities: dict[str, RootAuthority] = {}
    for document in application["authorities"]:
        authority = authority_from_document(document)
        being_ref = authority.manifest.being_ref
        if being_ref in authorities:
            raise MessagingConfigError("messaging_visibility_installation_rejected")
        authorities[being_ref] = authority
    return authorities


def _current_epoch(
    authority: RootAuthority | RootHistoryAuthority,
) -> RootAuthority:
    """Narrow a possibly history-preserving authority to its present epoch."""

    return (
        authority.active if isinstance(authority, RootHistoryAuthority) else authority
    )


def _runtime_authority(
    runtime: HostedRuntime,
) -> RootAuthority | RootHistoryAuthority:
    """One loaded runtime's authority, narrowed and fail-closed.

    The ledger types its authority more widely than the root chain this module
    signs against, so the same narrowing ``_identity`` already performs is the
    only shape accepted here.
    """

    authority = runtime.service.ledger.authority
    if not isinstance(authority, (RootAuthority, RootHistoryAuthority)):
        raise MessagingConfigError("messaging_binding_rejected")
    return authority


def _runtime_epoch(runtime: HostedRuntime) -> RootAuthority:
    """The present epoch of one loaded runtime."""

    return _current_epoch(_runtime_authority(runtime))


def _verify_visibility_participant(
    authorities: Mapping[str, RootAuthority | RootHistoryAuthority],
    participant: str,
    document: Any,
    binding: Any,
    *,
    at_ms: int,
) -> None:
    verify_visibility_participant(
        authorities[participant], participant, document, binding, at_ms=at_ms
    )


def _verified_application_authorities(
    application: Mapping[str, Any],
    trusted: Mapping[str, RootAuthority | RootHistoryAuthority],
) -> dict[str, RootAuthority | RootHistoryAuthority]:
    """Retain verified runtime history only for an exactly matching active pin."""
    result: dict[str, RootAuthority | RootHistoryAuthority] = dict(
        _application_authorities(application)
    )
    for participant, pinned in tuple(result.items()):
        verified = trusted.get(participant)
        if verified is not None:
            if _current_epoch(verified) != pinned:
                raise MessagingConfigError("messaging_visibility_installation_rejected")
            result[participant] = verified
    return result


def _runtime_authorities(
    runtime: HostedRuntime,
) -> dict[str, RootAuthority | RootHistoryAuthority]:
    """Public authorities from the already verified, locked runtime."""
    own = _runtime_authority(runtime)
    result = {own.manifest.being_ref: own}
    sources = runtime.service.sources
    if sources is not None:
        for participant, ledger in sources.registry.known_ledgers.items():
            if not isinstance(ledger.authority, (RootAuthority, RootHistoryAuthority)):
                raise MessagingConfigError("messaging_binding_rejected")
            result[participant] = ledger.authority
    return result


def public_authority_history(
    document: Mapping[str, Any],
    history: Sequence[Any],
) -> RootHistoryAuthority:
    """Verify bounded public epochs ending at one explicitly selected Root.

    The caller must authenticate ``document`` as its intended current authority;
    a valid chain alone never approves a peer or a group admission. This pure
    reader opens no custody, ledger or conversation store. Full epoch snapshots
    retain their own control state; compact restart epochs share the following
    epoch's unchanged control/credential inventory, as in native runtime bundles.
    """
    active = authority_from_document(document)
    if (
        not isinstance(history, Sequence)
        or isinstance(history, (str, bytes, bytearray))
        or len(history) > 256
        or any(not isinstance(entry, Mapping) for entry in history)
    ):
        raise MessagingConfigError("messaging_republish_peer_conflict")
    historical: list[RootAuthority] = []
    following = active
    for entry in reversed(history):
        if set(entry) == {"manifest", "successor"}:
            epoch = RootAuthority(
                BeingManifest.from_value(entry["manifest"]),
                following.state,
                following.credentials,
                following.incarnations,
            )
        elif set(entry) == {
            "manifest",
            "control_artifacts",
            "control_head",
            "credentials",
            "incarnations",
            "successor",
        }:
            epoch = authority_from_document(
                {
                    "schema": AUTHORITY_SCHEMA,
                    **{
                        key: value for key, value in entry.items() if key != "successor"
                    },
                }
            )
        else:
            raise MessagingConfigError("messaging_republish_peer_conflict")
        historical.append(epoch)
        following = epoch
    return RootHistoryAuthority(
        active, list(reversed(historical)), [entry["successor"] for entry in history]
    )


def known_peer_successor(
    previous: Mapping[str, Any],
    document: Mapping[str, Any],
    history: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, Any], RootHistoryAuthority]:
    """Derive one existing peer's exact descendant; never enroll an unknown peer."""
    verified = public_authority_history(document, history)
    known = {
        key: copy.deepcopy(value) for key, value in document.items() if key != "schema"
    }
    known["authority_history"] = copy.deepcopy(list(history))
    controls, epochs = previous["control_artifacts"], previous["authority_history"]
    if (
        known["control_artifacts"][: len(controls)] != controls
        or known["authority_history"][: len(epochs)] != epochs
    ):
        raise MessagingConfigError("messaging_republish_peer_conflict")
    anchored = next(
        (
            epoch
            for epoch in (*verified.historical, verified.active)
            if epoch.manifest.value == previous["manifest"]
            and epoch.state.head == previous["control_head"]
        ),
        None,
    )
    if anchored is None or any(
        getattr(anchored, field).get(artifact["artifact_id"]) != artifact
        for field in ("credentials", "incarnations")
        for artifact in previous[field]
    ):
        raise MessagingConfigError("messaging_republish_peer_conflict")
    known["ledger_filename"] = (
        previous["ledger_filename"]
        if known["manifest"] == previous["manifest"]
        else "peer-successor-" + config_digest(known["manifest"]) + ".sqlite"
    )
    return known, verified


def adopt_peer_authority(
    runtime: HostedRuntime,
    document: Mapping[str, Any],
    history: Sequence[Mapping[str, Any]],
    *,
    bundle_name: str = "runtime.json",
) -> dict[str, Any]:
    """Locked, resumable foreign-authority update preserving all local identity.

    This changes no custody, routes, grants, capabilities or acceptance. The
    caller must subsequently reload and republish affected applications before
    readiness. Incomplete adoption is forward-resumable, never reported ready.
    """
    import sqlite3
    from contextlib import closing

    from .ledger import Ledger
    from .runtime import _read_bundle, _safe_file
    from .weave import verify_event

    root = _directory(runtime.state_root)
    path = _safe_file(root, bundle_name, must_exist=True)
    bundle = _read_bundle(path)
    _current_authority_document(runtime, bundle_name)
    peer = document["manifest"]["being_ref"]
    sources = runtime.service.sources
    if sources is None or peer not in sources.registry.known_ledgers:
        raise MessagingConfigError("messaging_republish_peer_untrusted")
    ledger = sources.registry.known_ledgers[peer]
    rows = bundle["sources"]["known_beings"]
    matching = [row for row in rows if row["manifest"]["being_ref"] == peer]
    if len(matching) != 1:
        raise MessagingConfigError("messaging_republish_peer_conflict")
    previous = matching[0]
    old_document = {
        "schema": AUTHORITY_SCHEMA,
        **{key: previous[key] for key in document if key != "schema"},
    }
    if authority_from_document(old_document) != _current_epoch(ledger.authority):
        raise MessagingConfigError("messaging_republish_epoch_mismatch")
    known, authority = known_peer_successor(previous, document, history)
    if known == previous:
        return {
            "status": "current",
            "peer_being_ref": peer,
            "manifest_hash": authority.manifest.digest,
            "manifest_revision": authority.manifest.value["revision"],
        }
    member = next(
        row
        for row in authority.manifest.value["embodiments"]
        if row["status"] == "active"
    )
    credential = authority.credentials[member["embodiment_credential_id"]]
    origin = {
        key: member[key] for key in ("body_ref", "embodiment_id", "incarnation_id")
    }
    origin["principal_id"] = credential["body"]["transport_principals"][0][
        "principal_id"
    ]
    destination = _safe_file(root, known["ledger_filename"], must_exist=False)
    # The selected predecessor remains the authoritative store until the bundle
    # switches. An interrupted attempt's unselected copy can be stale: refresh
    # the entire SQLite snapshot on every retry, including journals and heads.
    copy_path = root / (".peer-ledger-" + secrets.token_hex(16))
    _write(root, copy_path.name, b"")
    try:
        with (
            ledger._database() as before,
            closing(sqlite3.connect(copy_path)) as after,
        ):
            before.backup(after)
            for (event_json,) in after.execute("SELECT event_json FROM events"):
                verify_event(json.loads(event_json), authority)
        _sync(root)
        os.replace(copy_path, destination)
    finally:
        copy_path.unlink(missing_ok=True)
    with closing(sqlite3.connect(destination)) as database:
        for (event_json,) in database.execute("SELECT event_json FROM events"):
            verify_event(json.loads(event_json), authority)
        selected = database.execute(
            "SELECT value FROM metadata WHERE key='local_embodiment_id'"
        ).fetchone()[0]
    if selected not in (ledger.local_origin["embodiment_id"], origin["embodiment_id"]):
        raise MessagingConfigError("messaging_republish_peer_conflict")
    advanced = Ledger(
        destination,
        authority=authority,
        local_origin=origin
        if selected == origin["embodiment_id"]
        else ledger.local_origin,
        clock=runtime.service.clock,
    )
    advanced.initialize()
    with advanced._database() as database:
        database.execute("BEGIN IMMEDIATE")
        database.execute(
            "UPDATE metadata SET value=? WHERE key='local_embodiment_id'",
            (member["embodiment_id"],),
        )
        database.commit()
    Ledger(
        destination,
        authority=authority,
        local_origin=origin,
        clock=runtime.service.clock,
    ).initialize()
    candidate = copy.deepcopy(bundle)
    candidate["sources"]["known_beings"][rows.index(previous)] = known
    previous_sha = config_digest(bundle)
    backup = bundle_name + ".pre-peer-" + previous_sha
    if not (root / backup).exists():
        _write(root, backup, canonical_bytes(bundle))
    temporary = ".peer-authority-" + secrets.token_hex(16) + ".json"
    _write(root, temporary, canonical_bytes(candidate))
    _sync(root)
    if _read_bundle(path) != bundle:
        raise MessagingConfigError("messaging_republish_peer_conflict")
    os.replace(root / temporary, path)
    _sync(root)
    receipt = {
        "schema": "dm.messaging.peer-authority-adoption/v1",
        "status": "accepted-awaiting-republication",
        "peer_being_ref": peer,
        "manifest_hash": authority.manifest.digest,
        "manifest_revision": authority.manifest.value["revision"],
        "previous_runtime_sha256": previous_sha,
        "runtime_sha256": config_digest(candidate),
    }
    return {"document": receipt, "binding": create_binding(runtime, receipt)}


def _owner_visibility_controller(
    *,
    authorities: Mapping[str, RootAuthority | RootHistoryAuthority],
    application_sha256: str,
    installation_path: Path,
    authority: RootAuthority | RootHistoryAuthority,
    origin: Mapping[str, Any],
    runtime_id: str,
    runtime_label: str,
    signer_public_key: bytes,
    clock: Callable[[], int],
    catalog_mode: str,
    presentation_resolver: Callable[[str], str] | None = None,
) -> MandatoryEgressController:
    """Bind one owner installation to a selected app and the present epoch.

    Shared by the daemon's visibility factory and by ``republish`` so that the
    verification a re-issued installation has to survive is literally the one the
    daemon applies, not a second implementation that can drift from it.
    """

    owner_identity = _public_identity(
        authority,
        origin,
        runtime_id,
        runtime_label,
        clock(),
    )
    selected_owner = authorities.get(owner_identity["being_ref"])
    # The application pins the current public authority, not the wrapper
    # that additionally verifies events from earlier credential epochs.
    if selected_owner is None or _current_epoch(selected_owner) != _current_epoch(
        authority
    ):
        raise MessagingConfigError("messaging_visibility_installation_rejected")

    def verify_owner(document: Any, binding: Any) -> None:
        verify_public_binding(
            owner_identity,
            signer_public_key,
            document,
            binding,
        )

    def verify_participant(participant: str, document: Any, binding: Any) -> None:
        _verify_visibility_participant(
            authorities,
            participant,
            document,
            binding,
            at_ms=clock(),
        )

    return load_owner_visibility_file(
        installation_path,
        expected_application_sha256=application_sha256,
        verify_owner_binding=verify_owner,
        verify_participant_binding=verify_participant,
        clock=clock,
        catalog_mode=cast(Any, catalog_mode),
        presentation_resolver=presentation_resolver,
    )


def _visibility_factory(
    application: Mapping[str, Any],
    installation_path: Path,
    *,
    clock: Callable[[], int],
    catalog_mode: str,
) -> VisibilityFactory:
    """Bind an owner installation to the selected app and current authorities.

    A v4 tribe application is served with closed native visibility, exactly
    like a new being's (specs/tribe-membership.md §7): it sends only through its
    mailbox outbox and its echo goes to the paired human's general conversation
    through the owner's journal. A body rebuilt from v3 may still be given its
    earlier published installation; that installation is retired from serving
    and is not read, but its files and history stay where they are.
    """

    validate_shape(application)
    if application["schema"] == APPLICATION_SCHEMA_V4:

        def closed(_context: VisibilityFactoryContext) -> MandatoryEgressController:
            return closed_visibility(clock=clock, catalog_mode="migrate")

        return closed
    application_sha256 = config_digest(application)

    def factory(context: VisibilityFactoryContext) -> MandatoryEgressController:
        return _owner_visibility_controller(
            authorities=_verified_application_authorities(
                application, context.authorities
            ),
            application_sha256=application_sha256,
            installation_path=installation_path,
            authority=context.authority,
            origin=context.origin,
            runtime_id=context.runtime_id,
            runtime_label=context.runtime_label,
            signer_public_key=context.signer_public_key,
            clock=clock,
            presentation_resolver=context.display_identity,
            catalog_mode=catalog_mode,
        )

    return factory


def host_visibility_factory(
    app_directory: Path | str,
    installation_path: Path | str,
    *,
    clock: Callable[[], int],
) -> VisibilityFactory:
    """Verify an existing app and installation for a host under its runtime lock.

    Pass this factory to load_runtime together with read_application_authorities;
    then load_application before readiness. No signing, migration or network I/O.
    Unlike the bare daemon, the installation binds the messaging application,
    not the runtime bundle. An invalid publication fails before opening stores.
    """

    def factory(context: VisibilityFactoryContext) -> MandatoryEgressController:
        identity = _public_identity(
            context.authority,
            context.origin,
            context.runtime_id,
            context.runtime_label,
            clock(),
        )
        application, _ = _read_publication(
            _directory(app_directory),
            lambda value, binding: verify_public_binding(
                identity, context.signer_public_key, value, binding
            ),
        )
        return _visibility_factory(
            application, Path(installation_path), clock=clock, catalog_mode="validate"
        )(context)

    return factory


def _write(root: Path, name: str, raw: bytes) -> None:
    fd = os.open(
        root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    try:
        view = memoryview(raw)
        while view:
            written = os.write(fd, view)
            if not written:
                raise OSError()
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def _sync(root: Path) -> None:
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


_CAPABILITY_ENTRY_STAGE_LIMIT = 8
_CAPABILITY_ENTRY_MAX_BYTES = 4 * 1024 * 1024


def _cleanup_retained_entry_staging(
    root: Path, final_name: str, *, error_code: str
) -> None:
    """Remove only bounded, private residue for one exact journal entry."""
    prefix = final_name + ".stage-"
    pattern = re.compile(re.escape(prefix) + r"[0-9a-f]{32}$")
    candidates: list[Path] = []
    for path in root.iterdir():
        if not path.name.startswith(prefix):
            continue
        candidates.append(path)
        if len(candidates) > _CAPABILITY_ENTRY_STAGE_LIMIT:
            raise MessagingConfigError(error_code)
    removed = False
    for path in candidates:
        if pattern.fullmatch(path.name) is None:
            raise MessagingConfigError(error_code)
        try:
            info = path.lstat()
        except OSError as exception:
            raise MessagingConfigError(error_code) from exception
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or info.st_size > _CAPABILITY_ENTRY_MAX_BYTES
        ):
            raise MessagingConfigError(error_code)
        path.unlink()
        removed = True
    if removed:
        _sync(root)


def _publish_retained_entry(
    root: Path, final_name: str, raw: bytes, *, error_code: str
) -> None:
    """Install complete fsynced journal bytes atomically and without replacement."""
    final_path = root / final_name
    try:
        final_path.lstat()
    except FileNotFoundError:
        pass
    except OSError as exception:
        raise MessagingConfigError(error_code) from exception
    else:
        if protected_read(final_path) != raw:
            raise MessagingConfigError(error_code)
        _cleanup_retained_entry_staging(root, final_name, error_code=error_code)
        _sync(root)
        return

    _cleanup_retained_entry_staging(root, final_name, error_code=error_code)
    staging_name = final_name + ".stage-" + secrets.token_hex(16)
    _write(root, staging_name, raw)
    _publish(root / staging_name, final_path)
    _sync(root)


def _publish_capability_entry(root: Path, final_name: str, raw: bytes) -> None:
    _publish_retained_entry(
        root, final_name, raw, error_code="messaging_capability_state_rejected"
    )


def _initialize_capability_state(
    runtime: HostedRuntime, descriptor: Mapping[str, Any]
) -> None:
    """Publish the immutable authenticated genesis outside app generations."""
    _, stem = _capability_journal_names(runtime, descriptor)
    record = capability_state_record(
        runtime,
        descriptor,
        sequence=0,
        predecessor_sha256=None,
        action="activate",
        occurred_at_ms=runtime.service.clock(),
    )
    raw = canonical_bytes(record)
    _publish_capability_entry(
        runtime.state_root,
        stem + "-00000000000000000000.json",
        raw,
    )
    _write(runtime.state_root, stem + "-current.json", raw)
    _write(runtime.state_root, stem + "-floor.json", raw)
    _sync(runtime.state_root)
    read_capability_state(runtime, descriptor)


def _publish_capability_pointers(
    runtime: HostedRuntime,
    stem: str,
    raw: bytes,
) -> None:
    temporary = stem + "-current-" + secrets.token_hex(16) + ".json"
    floor_temporary = stem + "-floor-" + secrets.token_hex(16) + ".json"
    _write(runtime.state_root, temporary, raw)
    _write(runtime.state_root, floor_temporary, raw)
    _sync(runtime.state_root)
    os.replace(
        runtime.state_root / floor_temporary,
        runtime.state_root / (stem + "-floor.json"),
    )
    os.replace(
        runtime.state_root / temporary,
        runtime.state_root / (stem + "-current.json"),
    )
    _sync(runtime.state_root)


def _repair_capability_pointers(
    runtime: HostedRuntime,
    descriptor: Mapping[str, Any],
) -> dict[str, Any]:
    """Move interrupted pointers forward to the exact authenticated chain head."""
    _identity, stem, chain = _capability_state_chain(runtime, descriptor)
    latest, latest_raw = chain[-1]
    expected = {
        "capability_id": descriptor["capability_id"],
        "client_id": descriptor["client_id"],
        "key_id": descriptor["key_id"],
        "descriptor_sha256": config_digest(descriptor),
    }
    if any(latest[field] != value for field, value in expected.items()):
        raise MessagingConfigError("messaging_capability_stale")
    retained = {raw for _body, raw in chain}
    for suffix in ("current", "floor"):
        pointer = protected_read(runtime.state_root / f"{stem}-{suffix}.json")
        if pointer not in retained:
            raise MessagingConfigError("messaging_capability_state_rejected")
    _publish_capability_pointers(runtime, stem, latest_raw)
    return read_capability_state(runtime, descriptor, require_active=False)


def _replace_capability_state(
    runtime: HostedRuntime,
    previous_descriptor: Mapping[str, Any],
    descriptor: Mapping[str, Any],
) -> None:
    """Append the authenticated successor and durably move both high-water pointers."""
    state = read_capability_state(runtime, previous_descriptor)
    old_identity, stem = _capability_journal_names(runtime, previous_descriptor)
    new_identity, new_stem = _capability_journal_names(runtime, descriptor)
    if (
        old_identity != new_identity
        or stem != new_stem
        or previous_descriptor["client_id"] != descriptor["client_id"]
        or previous_descriptor["key_id"] != descriptor["key_id"]
    ):
        raise MessagingConfigError("messaging_capability_state_rejected")
    current = protected_read(runtime.state_root / (stem + "-current.json"))
    record = capability_state_record(
        runtime,
        descriptor,
        sequence=state["sequence"] + 1,
        predecessor_sha256=hashlib.sha256(current).hexdigest(),
        action="replace",
        occurred_at_ms=max(runtime.service.clock(), state["occurred_at_ms"]),
    )
    raw = canonical_bytes(record)
    _publish_capability_entry(
        runtime.state_root,
        stem + f"-{state['sequence'] + 1:020d}.json",
        raw,
    )
    _publish_capability_pointers(runtime, stem, raw)
    read_capability_state(runtime, descriptor)


def _publish(staging: Path, target: Path) -> None:
    # Never emulate exclusive publication with exists()+rename(): another
    # provisioner could create even an empty destination between those calls.
    if sys.platform not in {"linux", "darwin"}:
        raise MessagingConfigError("messaging_exclusive_publication_unsupported")
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        # Apple's <sys/stdio.h>: renamex_np(..., RENAME_EXCL=0x4).
        rename = getattr(libc, "renamex_np", None)
        arguments = (os.fsencode(staging), os.fsencode(target), 0x4)
        types = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    else:
        rename = getattr(libc, "renameat2", None)
        arguments = (-100, os.fsencode(staging), -100, os.fsencode(target), 1)
        types = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
    if rename is None:
        raise MessagingConfigError("messaging_exclusive_publication_unsupported")
    rename.argtypes = types
    rename.restype = ctypes.c_int
    if rename(*arguments) != 0:
        raise MessagingConfigError("messaging_destination_exists_or_unavailable")


def _publication(
    runtime: HostedRuntime, application: Any, generation: str, predecessor: str | None
) -> bytes:
    body = {
        "schema": "dm.messaging.publication/v1",
        "generation": generation,
        "application_sha256": config_digest(application),
        "predecessor_sha256": predecessor,
    }
    return canonical_bytes({"body": body, "binding": create_binding(runtime, body)})


def upgrade_semantic_receipts(
    runtime: HostedRuntime,
    app_directory: Path | str,
    *,
    expected_application_sha256: str,
) -> dict[str, Any]:
    """Offline, runtime-lock-held V1 -> V2 successor; never a model RPC.

    Metadata staging precedes the irreversible schema transition. Exact retry
    selects the same signed successor after interruption. No store/key is copied.
    A communication anchor mismatch remains a recovery error, not permission to
    reconstruct history. The V1 binding domain already signs the application hash.
    """
    import fcntl

    from .messaging_config import APPLICATION_SCHEMA_V2

    root = _directory(app_directory)

    def upgrade_inbox_admission(application: Mapping[str, Any]) -> None:
        for name in ("inbox", "outgoing-context"):
            path = root / application["stores"][name]
            _validate_store_schema(name, path)
            MessagingInboxStore.upgrade_admission_path(path)

    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous, metadata = read_publication(runtime, root)
        publication = read_document(root / "publication.json")
        if previous["schema"] == APPLICATION_SCHEMA_V2:
            if publication["body"]["predecessor_sha256"] != expected_application_sha256:
                raise MessagingConfigError("messaging_semantic_migration_conflict")
            upgrade_inbox_admission(previous)
            load_application(runtime, root)
            _sync(root)
            return {
                "status": "semantic-v2",
                "application_sha256": config_digest(previous),
                "predecessor_sha256": expected_application_sha256,
            }
        if config_digest(previous) != expected_application_sha256:
            raise MessagingConfigError("messaging_semantic_migration_conflict")
        communication = runtime.service.communication
        assert communication is not None
        application = {**previous, "schema": APPLICATION_SCHEMA_V2}
        validate_shape(application)
        digest = config_digest(application)
        generation = "generation-" + digest[:32]
        destination = root / generation
        # An already staged exact generation is continuation evidence, not new
        # admission. Always reverify its signature and exact predecessor bytes.
        if destination.exists():
            if read_document(
                destination / "application.json"
            ) != application or protected_read(
                destination / "client.json"
            ) != protected_read(metadata / "client.json"):
                raise MessagingConfigError("messaging_semantic_migration_conflict")
            verify_binding(
                runtime, application, read_document(destination / "binding.json")
            )
            staged_publication = read_document(destination / "successor.json")
            verify_binding(
                runtime, staged_publication["body"], staged_publication["binding"]
            )
            if staged_publication["body"] != {
                "schema": "dm.messaging.publication/v1",
                "generation": generation,
                "application_sha256": digest,
                "predecessor_sha256": expected_application_sha256,
            }:
                raise MessagingConfigError("messaging_semantic_migration_conflict")
        else:
            if communication.receipts_v2:
                raise MessagingConfigError(
                    "messaging_semantic_migration_evidence_missing"
                )
            load_application(
                runtime, root
            )  # complete predecessor/current authority validation
            # Finish V1 reserved authoring before switching producer request hashes.
            import sqlite3
            from contextlib import closing

            with closing(
                sqlite3.connect(
                    (root / previous["stores"]["outbox"]).as_uri() + "?mode=ro",
                    uri=True,
                )
            ) as database:
                for (raw_plan,) in database.execute(
                    "SELECT plan FROM messaging_outbox WHERE evidence IS NULL"
                ):
                    deadline = json.loads(raw_plan).get("expires_at_ms")
                    # Expired reservations remain byte-identical and nonrenewable;
                    # they cannot prevent migration forever or authorize new work.
                    if type(deadline) is not int or deadline > runtime.service.clock():
                        raise MessagingConfigError(
                            "messaging_semantic_migration_drain_required"
                        )
            staging = Path(tempfile.mkdtemp(prefix="semantic-stage-", dir=root))
            _write(staging, "application.json", canonical_bytes(application))
            _write(
                staging,
                "binding.json",
                canonical_bytes(create_binding(runtime, application)),
            )
            _write(staging, "client.json", protected_read(metadata / "client.json"))
            _write(
                staging,
                "successor.json",
                _publication(
                    runtime, application, generation, expected_application_sha256
                ),
            )
            _sync(staging)
            _publish(staging, destination)
            _sync(root)
        # This is the durable V2 admission boundary. Existing authenticated rows
        # become explicit V1 rows before the communication schema can commit V2.
        upgrade_inbox_admission(previous)
        if not communication.receipts_v2:
            communication.upgrade_receipts_v2()
        # Catalogs, current grants, and exact client material before selection.
        _compose(runtime, root, application, metadata_root=destination)
        temporary = "publication-" + secrets.token_hex(16) + ".json"
        _write(root, temporary, protected_read(destination / "successor.json"))
        _sync(root)
        current, _ = read_publication(runtime, root)
        if config_digest(current) != expected_application_sha256:
            raise MessagingConfigError("messaging_semantic_migration_conflict")
        os.replace(root / temporary, root / "publication.json")
        try:
            _sync(root)
        except OSError:
            raise MessagingConfigError(
                "messaging_published_durability_uncertain"
            ) from None
        load_application(runtime, root)
        return {
            "status": "semantic-v2",
            "application_sha256": digest,
            "predecessor_sha256": expected_application_sha256,
        }
    finally:
        os.close(fd)


def renew(
    runtime: HostedRuntime,
    app_directory: Path | str,
    *,
    expected_application_sha256: str,
) -> dict[str, Any]:
    """Trusted offline operator only; caller must hold the runtime daemon lock.

    Serialize operators on the app directory as well. Publish metadata only: no
    security-bearing database, transport key, or custody is copied or reset.
    The previous capability may be expired; current grants/identity may not.
    """
    import fcntl

    root = _directory(app_directory)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous, metadata = read_publication(runtime, root)
        if config_digest(previous) != expected_application_sha256:
            raise MessagingConfigError("messaging_renewal_conflict")
        application = copy.deepcopy(previous)
        key = protected_read(root / previous["client"]["secret_file"], size=32)
        # Verify the predecessor's client material even though its deadline may
        # have elapsed. No key rotation: callers use the same protected key path.
        old_config = read_document(metadata / "client.json")
        if (
            old_config
            != {
                "schema": "dm.local.client-config/v3",
                "capability": previous["client"]["descriptor"],
                "expected_server": dict(runtime.service.origin),
                "runtime_id": runtime.service.runtime_id,
                "runtime_label": runtime.service.runtime_label,
            }
            or hashlib.sha256(key).hexdigest() != previous["client"]["secret_sha256"]
        ):
            raise MessagingConfigError("messaging_renewal_conflict")
        now = runtime.service.clock()
        cap = create_messaging_capability(
            key,
            client_id=previous["client"]["descriptor"]["client_id"],
            methods=sorted(MESSAGING_METHODS),
            not_before_ms=now,
        )
        if (
            previous["client"]["descriptor"]["schema"] == "dm.local.capability/v2"
            and now <= previous["client"]["descriptor"]["validity"]["not_before_ms"]
        ):
            raise MessagingConfigError("messaging_renewal_conflict")
        application["client"]["descriptor"] = cap.descriptor
        validate_shape(application)
        generation = "generation-" + secrets.token_hex(16)
        destination = root / generation
        destination.mkdir(mode=0o700)
        # Failed candidate generations are retained for diagnosis, never selected.
        _write(destination, "application.json", canonical_bytes(application))
        _write(
            destination,
            "binding.json",
            canonical_bytes(create_binding(runtime, application)),
        )
        _write(
            destination,
            "client.json",
            canonical_bytes(
                {
                    "schema": "dm.local.client-config/v3",
                    "capability": cap.descriptor,
                    "expected_server": dict(runtime.service.origin),
                    "runtime_id": runtime.service.runtime_id,
                    "runtime_label": runtime.service.runtime_label,
                }
            ),
        )
        _compose(
            runtime,
            root,
            application,
            metadata_root=destination,
            capability_predecessor=previous["client"]["descriptor"],
        )
        _sync(destination)
        temporary = "publication-" + secrets.token_hex(16) + ".json"
        _write(
            root,
            temporary,
            _publication(runtime, application, generation, expected_application_sha256),
        )
        _sync(root)
        # Check again immediately before the sole visibility transition.
        current, _ = read_publication(runtime, root)
        if config_digest(current) != expected_application_sha256:
            raise MessagingConfigError("messaging_renewal_conflict")
        os.replace(root / temporary, root / "publication.json")
        _replace_capability_state(
            runtime, previous["client"]["descriptor"], cap.descriptor
        )
        try:
            _sync(root)
        except OSError:
            raise MessagingConfigError(
                "messaging_published_durability_uncertain"
            ) from None
        try:
            load_application(runtime, root)
        except Exception:
            raise MessagingConfigError(
                "messaging_published_validation_failed"
            ) from None
        return {
            "status": "renewed",
            "application_sha256": config_digest(application),
            "predecessor_sha256": expected_application_sha256,
            "client_config": generation + "/client.json",
            "client_key": "client.key",
        }
    except MessagingConfigError:
        raise
    except Exception:
        raise MessagingConfigError("messaging_renewal_rejected") from None
    finally:
        os.close(fd)


def revoke_capability(
    runtime: HostedRuntime,
    app_directory: Path | str,
    *,
    expected_application_sha256: str,
) -> dict[str, Any]:
    """Irreversibly revoke one published messaging capability while offline."""
    import fcntl

    root = _directory(app_directory)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        application, _ = read_publication(runtime, root)
        if config_digest(application) != expected_application_sha256:
            raise MessagingConfigError("messaging_capability_revocation_conflict")
        descriptor = application["client"]["descriptor"]
        try:
            state = read_capability_state(runtime, descriptor, require_active=False)
        except MessagingConfigError as exception:
            if str(exception) != "messaging_capability_state_rejected":
                raise
            state = _repair_capability_pointers(runtime, descriptor)
        if state["action"] == "revoke":
            return {
                "status": "revoked",
                "application_sha256": expected_application_sha256,
                "capability_id": descriptor["capability_id"],
                "sequence": state["sequence"],
            }
        _, stem = _capability_journal_names(runtime, descriptor)
        current = protected_read(runtime.state_root / (stem + "-current.json"))
        record = capability_state_record(
            runtime,
            descriptor,
            sequence=state["sequence"] + 1,
            predecessor_sha256=hashlib.sha256(current).hexdigest(),
            action="revoke",
            occurred_at_ms=max(runtime.service.clock(), state["occurred_at_ms"]),
        )
        raw = canonical_bytes(record)
        entry_name = stem + f"-{state['sequence'] + 1:020d}.json"
        _publish_capability_entry(runtime.state_root, entry_name, raw)
        _publish_capability_pointers(runtime, stem, raw)
        confirmed = read_capability_state(runtime, descriptor, require_active=False)
        if confirmed["action"] != "revoke":
            raise MessagingConfigError("messaging_capability_state_rejected")
        return {
            "status": "revoked",
            "application_sha256": expected_application_sha256,
            "capability_id": descriptor["capability_id"],
            "sequence": confirmed["sequence"],
        }
    except MessagingConfigError:
        raise
    except Exception:
        raise MessagingConfigError("messaging_capability_revocation_rejected") from None
    finally:
        os.close(fd)


def _published_predecessor_descriptor(
    runtime: HostedRuntime,
    root: Path,
    application: Mapping[str, Any],
) -> Mapping[str, Any]:
    """Recover the exact signed predecessor selected by publication metadata."""
    publication = read_document(root / "publication.json")
    predecessor_sha256 = publication["body"]["predecessor_sha256"]
    if predecessor_sha256 is None:
        raise MessagingConfigError("messaging_capability_state_rejected")
    matches: list[Mapping[str, Any]] = []
    metadata_roots = [root]
    for candidate in root.iterdir():
        if candidate.name.startswith("generation-") and candidate.is_dir():
            metadata_roots.append(_directory(candidate))
    for metadata_root in metadata_roots:
        candidate_path = metadata_root / "application.json"
        if not candidate_path.exists():
            continue
        candidate = read_document(candidate_path)
        if config_digest(candidate) != predecessor_sha256:
            continue
        validate_shape(candidate)
        verify_binding(
            runtime,
            candidate,
            read_document(metadata_root / "binding.json"),
        )
        matches.append(candidate)
    if not matches or any(candidate != matches[0] for candidate in matches[1:]):
        raise MessagingConfigError("messaging_capability_state_rejected")
    predecessor = matches[0]["client"]["descriptor"]
    descriptor = application["client"]["descriptor"]
    if (
        predecessor["client_id"] != descriptor["client_id"]
        or predecessor["key_id"] != descriptor["key_id"]
    ):
        raise MessagingConfigError("messaging_capability_state_rejected")
    return cast(Mapping[str, Any], predecessor)


def recover(
    runtime: HostedRuntime,
    app_directory: Path | str,
    *,
    expected_application_sha256: str,
) -> dict[str, Any]:
    """Validate exact published state and finish an interrupted renewal journal."""
    import fcntl

    target = _directory(app_directory)
    fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        application, _metadata = read_publication(runtime, target)
        if config_digest(application) != expected_application_sha256:
            raise MessagingConfigError("messaging_recovery_conflict")
        try:
            load_application(runtime, target)
        except MessagingConfigError as exception:
            if str(exception) == "messaging_capability_stale":
                predecessor = _published_predecessor_descriptor(
                    runtime, target, application
                )
                _replace_capability_state(
                    runtime,
                    predecessor,
                    application["client"]["descriptor"],
                )
            elif str(exception) == "messaging_capability_state_rejected":
                state = _repair_capability_pointers(
                    runtime, application["client"]["descriptor"]
                )
                if state["action"] == "revoke":
                    raise MessagingConfigError("messaging_capability_revoked") from None
            else:
                raise
            load_application(runtime, target)
        try:
            _sync(target)
            _sync(target.parent)
        except OSError:
            raise MessagingConfigError(
                "messaging_published_durability_uncertain"
            ) from None
        return {
            "status": "configured",
            "application_sha256": expected_application_sha256,
        }
    finally:
        os.close(fd)


def prepare(
    runtime: HostedRuntime,
    app_directory: Path | str,
    specification: Any,
    *,
    secret_sources: Mapping[str, Path | str],
) -> dict[str, Any]:
    """Provision a NEW app directory from reviewed public spec and protected keys.

    secret_sources maps each exact route secret_file to an owner-only source Path.
    Keys must already have been exchanged by an independent trusted operation.
    No grant, identity, transport key or foreign ledger is invented here.

    A `dm.messaging.application/v4` tribe specification (mailbox and
    steward-signed membership, specs/tribe-membership.md) provisions a new
    being's tribe application directly: it has no transport routes, so
    secret_sources is empty, and it never carries an `archive`, which only
    `rebuild_tribe_application` produces from an existing v3 application.
    """

    staging = None
    try:
        target = Path(os.path.abspath(app_directory))
        _directory(target.parent)
        if target.exists() or target.is_symlink():
            raise MessagingConfigError("messaging_destination_exists_or_unavailable")
        if target == runtime.state_root or runtime.state_root in target.parents:
            raise ValueError()
        validate_shape(specification, specification=True)
        application = copy.deepcopy(specification)
        tribe = application["schema"] == APPLICATION_SCHEMA_V4
        if tribe and "archive" in application:
            raise MessagingConfigError("messaging_prepare_rejected")
        names = {route["secret_file"] for route in application_routes(application)}
        if set(secret_sources) != names:
            raise ValueError()
        route_keys = {
            name: protected_read(secret_sources[name], size=32) for name in names
        }
        staging = Path(
            tempfile.mkdtemp(prefix=".messaging-prepare-", dir=target.parent)
        )
        for name, key in route_keys.items():
            _write(staging, name, key)
        key = secrets.token_bytes(32)
        now = runtime.service.clock()
        cap = create_messaging_capability(
            key,
            client_id="client:messaging:" + secrets.token_hex(16),
            methods=sorted(MESSAGING_METHODS),
            not_before_ms=now,
        )
        application["client"] = {
            "descriptor": cap.descriptor,
            "secret_file": "client.key",
            "secret_sha256": hashlib.sha256(key).hexdigest(),
        }
        validate_shape(application)
        _write(staging, "client.key", key)
        _write(
            staging,
            "client.json",
            canonical_bytes(
                {
                    "schema": "dm.local.client-config/v3",
                    "capability": cap.descriptor,
                    "expected_server": dict(runtime.service.origin),
                    "runtime_id": runtime.service.runtime_id,
                    "runtime_label": runtime.service.runtime_label,
                }
            ),
        )
        _write(staging, "application.json", canonical_bytes(application))
        _write(
            staging,
            "binding.json",
            canonical_bytes(create_binding(runtime, application)),
        )
        persisted = read_document(staging / "application.json")
        verify_binding(runtime, persisted, read_document(staging / "binding.json"))
        _initialize_capability_state(runtime, cap.descriptor)
        existing_catalogs = runtime.egress.registered_catalog_ids()
        composed = _compose(runtime, staging, persisted, initialize=True)
        if tribe:
            # Creates the mailbox, outbox and membership stores; the served
            # composition reopens them from the published directory.
            _close_mailbox(composed)
        if runtime.egress.catalog_mode == "migrate" and runtime.egress.release_enabled:
            new_catalogs = runtime.egress.registered_catalog_ids() - existing_catalogs
            runtime.egress.migrate_registered_catalogs(
                new_catalogs, version=VISIBILITY_SCHEMA_VERSION
            )
            runtime.egress.validate_registered_catalogs(new_catalogs)
        _write(staging, "publication.json", _publication(runtime, persisted, ".", None))
        loaded = load_application(runtime, staging)
        if tribe:
            _close_mailbox(loaded)
        _sync(staging)
        _publish(staging, target)
        staging = None  # rename succeeded: published state must never be cleaned up
        try:
            _sync(target.parent)
        except OSError:
            raise MessagingConfigError(
                "messaging_published_durability_uncertain"
            ) from None
        try:
            loaded = load_application(runtime, target)
            if tribe:
                _close_mailbox(loaded)
        except Exception:
            raise MessagingConfigError(
                "messaging_published_validation_failed"
            ) from None
        return {
            "status": "configured",
            "application_sha256": config_digest(application),
            "schema": application["schema"],
            "runtime_id": runtime.service.runtime_id,
            "capability_id": cap.capability_id,
            "application_directory": str(target),
            "client_config": "client.json",
            "client_key": "client.key",
            "mirror_enabled": False,
        }
    except MessagingConfigError:
        raise
    except Exception:
        raise MessagingConfigError("messaging_prepare_rejected") from None
    finally:
        if staging is not None:
            shutil.rmtree(staging)


def _close_mailbox(view: HostedRuntime) -> None:
    """Close the stores a composed v4 mailbox opened (no listener exists yet)."""
    host = view.mailbox
    if host is None:
        return
    host.mailbox.close()
    host.outbox.close()
    if host.directory is not None:
        host.directory.close()
        if host.directory.membership is not None:
            host.directory.membership.close()


def _current_authority_document(
    runtime: HostedRuntime, bundle_name: str = "runtime.json"
) -> dict[str, Any]:
    """Project the runtime's present epoch as one public authority document.

    Reads public bundle data only. The projection is verified twice before it is
    returned: it must parse as an authority document, and both it and the bundle
    it came from must equal the epoch the loaded runtime is actually serving, so
    a stale file on disk can never be published as the present epoch.
    """

    from .runtime import _read_bundle, _safe_file

    bundle = _read_bundle(
        _safe_file(Path(runtime.state_root), bundle_name, must_exist=True)
    )
    document: dict[str, Any] = {
        "schema": AUTHORITY_SCHEMA,
        **{
            key: bundle[key]
            for key in (
                "control_artifacts",
                "control_head",
                "manifest",
                "credentials",
                "incarnations",
            )
        },
    }
    projected = authority_from_document(document)
    current = _runtime_epoch(runtime)
    if (
        projected != current
        or _current_epoch(authority_from_runtime_bundle(bundle)) != current
    ):
        raise MessagingConfigError("messaging_republish_epoch_mismatch")
    return document


def _reissue_installation(
    runtime: HostedRuntime,
    installation: Path | str,
    *,
    application_sha256: str,
) -> dict[str, Any]:
    """Re-sign one owner installation against a new application digest.

    A manifest advance moves the epoch that the owner's own attestations name, so
    two owner-side pins have to be re-issued: the installation's
    ``application_sha256``, and the owner's entry in ``acceptance_set.bindings``,
    which is a binding over the disclosure signed by this same embodiment key and
    therefore carries the epoch's manifest digest in its body.

    Everything a foreign participant accepted is carried over byte-identical. The
    ``disclosure`` does not change, so ``acceptance_set.disclosure_sha256`` does not
    change, and every binding whose actor is not this being still verifies against
    exactly the bytes it was issued over. No foreign acceptance is re-requested,
    widened, or silently reused for a different disclosure: what moves is
    owner-local authority over an unchanged disclosure.

    The installation generation advances because the policy's acceptance digest
    changed, which also fail-closes any echo retry command issued against the
    previous installation instead of letting it resolve ambiguously against a
    policy that is no longer current.

    The installation being replaced is kept beside the new one, so the operation
    stays reversible together with the runtime bundle it was issued under.
    """

    path = Path(os.path.abspath(installation))
    directory = _directory(path.parent)
    envelope = read_document(path)
    if not isinstance(envelope, dict) or set(envelope) != {"document", "binding"}:
        raise MessagingConfigError("messaging_visibility_installation_rejected")
    previous = envelope["document"]
    portable = (
        isinstance(previous, dict)
        and previous.get("schema") == "dm.messaging.visibility-installation/v2"
    )
    if not isinstance(previous, dict) or set(previous) != {
        "schema",
        "generation",
        "runtime_id",
        "application_sha256",
        "disclosure",
        "acceptance_set",
        "policy",
        "secrets",
        "publication_backend" if portable else "telegram_qualification",
    } | (
        {"private_sibling_visibility", "additional_private_sibling_visibility"}
        & previous.keys()
    ):
        raise MessagingConfigError("messaging_visibility_installation_rejected")
    if previous["application_sha256"] == application_sha256:
        return {
            "reissued": False,
            "installation_sha256": config_digest(previous),
        }
    # The installation being replaced must be authentic at the epoch it names.
    verify_binding_within_history(runtime, previous, envelope["binding"])

    being_ref = _runtime_epoch(runtime).manifest.being_ref
    if (
        previous["schema"]
        != (
            "dm.messaging.visibility-installation/v2"
            if portable
            else "dm.messaging.visibility-installation/v1"
        )
        or type(previous["generation"]) is not int
        or previous["runtime_id"] != runtime.service.runtime_id
    ):
        raise MessagingConfigError("messaging_visibility_installation_rejected")
    disclosure = previous["disclosure"]
    acceptance = previous["acceptance_set"]
    policy = previous["policy"]
    participants = disclosure["participants"]
    bindings = acceptance["bindings"]
    if (
        not isinstance(participants, list)
        or not isinstance(bindings, list)
        or len(bindings) != len(participants)
        or participants.count(being_ref) != 1
        or acceptance["disclosure_sha256"] != config_digest(disclosure)
        or policy["generation"] != previous["generation"]
        or policy["acceptance_digest"] != config_digest(acceptance)
    ):
        raise MessagingConfigError("messaging_visibility_installation_rejected")

    owner_index = participants.index(being_ref)
    foreign_before = [row for i, row in enumerate(bindings) if i != owner_index]
    # The owner re-attests the very same disclosure at the present epoch.
    successor_bindings = list(bindings)
    successor_bindings[owner_index] = create_binding(runtime, disclosure)
    successor_acceptance = {**acceptance, "bindings": successor_bindings}
    generation = previous["generation"] + 1
    document = {
        **previous,
        "generation": generation,
        "application_sha256": application_sha256,
        "acceptance_set": successor_acceptance,
        "policy": {
            **policy,
            "generation": generation,
            "acceptance_digest": config_digest(successor_acceptance),
        },
    }
    # Only owner-side pins moved. Everything a foreign participant accepted, and
    # every secret reference and qualification evidence, is carried over exactly.
    if (
        document["disclosure"] != previous["disclosure"]
        or document["secrets"] != previous["secrets"]
        or document["publication_backend" if portable else "telegram_qualification"]
        != previous["publication_backend" if portable else "telegram_qualification"]
        or successor_acceptance["disclosure_sha256"] != acceptance["disclosure_sha256"]
        or [row for i, row in enumerate(successor_bindings) if i != owner_index]
        != foreign_before
    ):
        raise MessagingConfigError("messaging_visibility_installation_rejected")

    successor = {"document": document, "binding": create_binding(runtime, document)}
    backup = path.with_name(path.name + ".pre-republish-" + secrets.token_hex(8))
    _write(directory, backup.name, canonical_bytes(envelope))
    temporary = ".installation-" + secrets.token_hex(16) + ".json"
    _write(directory, temporary, canonical_bytes(successor))
    _sync(directory)
    os.replace(directory / temporary, path)
    try:
        _sync(directory)
    except OSError:
        raise MessagingConfigError("messaging_published_durability_uncertain") from None
    return {
        "reissued": True,
        "installation_sha256": config_digest(document),
        "installation_generation": generation,
        "foreign_acceptances_preserved": len(foreign_before),
        "previous_installation_backup": backup.name,
    }


def _group_authority_successor(
    runtime: HostedRuntime,
    application: Mapping[str, Any],
    document: Mapping[str, Any],
    history: Sequence[Mapping[str, Any]],
) -> tuple[str, RootHistoryAuthority]:
    """Anchor a successor to the signed group and its approved trust history."""
    if application["schema"] != APPLICATION_SCHEMA_V3:
        raise MessagingConfigError("messaging_republish_peer_conflict")
    verified = public_authority_history(document, history)
    ref = verified.active.manifest.being_ref
    relationships = runtime.service.relationships
    if ref == _runtime_epoch(runtime).manifest.being_ref or relationships is None:
        raise MessagingConfigError("messaging_republish_peer_untrusted")
    pinned = _application_authorities(application).get(ref)
    resolver = (
        relationships.store.authority_resolver or relationships.authority_resolver
    )
    if resolver is None:
        raise MessagingConfigError("messaging_republish_peer_untrusted")
    approved = resolver(ref)
    epochs = (*verified.historical, verified.active)
    if pinned not in epochs or not isinstance(
        approved, (RootAuthority, RootHistoryAuthority)
    ):
        raise MessagingConfigError("messaging_republish_peer_conflict")
    if isinstance(approved, RootHistoryAuthority):
        accepted = (*approved.historical, approved.active)
        if epochs[: len(accepted)] != accepted:
            raise MessagingConfigError("messaging_republish_peer_conflict")
    elif approved not in epochs:
        raise MessagingConfigError("messaging_republish_peer_conflict")
    return ref, verified


def _resign_tribe_publication(
    runtime: HostedRuntime,
    root: Path,
    application: Mapping[str, Any],
    metadata: Path,
    publication: Mapping[str, Any],
) -> dict[str, Any]:
    """Sign an unchanged v4 application under the runtime's present epoch.

    The caller verified the document and its publication within the runtime's own
    history and holds the application lock with the unit stopped. The successor
    must compose exactly as the daemon will load it before it is selected; the
    previous generation stays in place.
    """

    application_sha256 = config_digest(application)
    revision = _runtime_epoch(runtime).manifest.value["revision"]
    result = {
        "schema": APPLICATION_SCHEMA_V4,
        "application_sha256": application_sha256,
        "manifest_revision": revision,
        "installation": {"reissued": False},
    }
    try:
        read_publication(runtime, root)
    except MessagingConfigError:
        pass
    else:
        return {
            "status": "current",
            "generation": publication["body"]["generation"],
            **result,
        }
    generation = "generation-" + secrets.token_hex(16)
    destination = root / generation
    destination.mkdir(mode=0o700)
    # A failed candidate is retained for diagnosis, never selected.
    _write(destination, "application.json", canonical_bytes(application))
    _write(
        destination,
        "binding.json",
        canonical_bytes(create_binding(runtime, application)),
    )
    _write(destination, "client.json", protected_read(metadata / "client.json"))
    _close_mailbox(_compose(runtime, root, application, metadata_root=destination))
    _sync(destination)
    temporary = "publication-" + secrets.token_hex(16) + ".json"
    _write(
        root,
        temporary,
        _publication(runtime, application, generation, application_sha256),
    )
    _sync(root)
    # Check again immediately before the sole visibility transition.
    if read_document(root / "publication.json") != publication:
        raise MessagingConfigError("messaging_republish_conflict")
    os.replace(root / temporary, root / "publication.json")
    try:
        _sync(root)
    except OSError:
        raise MessagingConfigError("messaging_published_durability_uncertain") from None
    selected, selected_metadata = read_publication(runtime, root)
    if selected != application or selected_metadata.name != generation:
        raise MessagingConfigError("messaging_republish_conflict")
    return {"status": "republished", "generation": generation, **result}


def republish(
    runtime: HostedRuntime,
    app_directory: Path | str,
    *,
    installation: Path | None = None,
    bundle_name: str = "runtime.json",
    peer_being_refs: Sequence[str] = (),
    group_peer_successor: tuple[Mapping[str, Any], Sequence[Mapping[str, Any]]]
    | None = None,
) -> dict[str, Any]:
    """Re-publish the current application against the runtime's present epoch.

    Enrolling another embodiment advances the being manifest, and an application
    publication together with its visibility installation are current-state
    documents that deliberately pin the epoch they were issued under. Nothing else
    about them is stale, so one enrollment used to strand a working link with no
    supported repair: ``renew``, ``recover`` and ``migrate-visibility`` all begin
    from a publication verified against the *current* epoch, and therefore refuse
    the very document that needs repairing.

    This derives one successor changing the local being's authority and only
    explicitly selected foreign authority. A group-only peer can carry its
    public successor chain without bilateral enrollment. Its predecessor must
    match the signed application and the loaded approved group history.
    Existing routes, stores, client and custody are retained. A route to a
    body that the successor retires is omitted from the new roster.

    The previous publication is first proved authentic with
    ``verify_binding_within_history``, so the successor is derived from a document
    this same embodiment signing key really issued at the epoch it names. An
    unverified file on disk is not a predecessor.

    A v4 tribe application pins no authority: the same document is signed again
    under the present epoch. It is served with closed visibility, so it takes
    neither an installation nor a foreign successor.

    Idempotent: when the published application already pins the present epoch the
    call reports the current digest and appends no generation.
    """

    import fcntl

    root = _directory(app_directory)
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current_authority = _runtime_epoch(runtime)
        being_ref = current_authority.manifest.being_ref
        current_document = _current_authority_document(runtime, bundle_name)

        publication = read_document(root / "publication.json")
        previous, metadata = _read_publication(root, lambda _document, _binding: None)
        if not isinstance(publication, dict) or set(publication) != {"body", "binding"}:
            raise MessagingConfigError("messaging_publication_rejected")
        verify_binding_within_history(
            runtime, previous, read_document(metadata / "binding.json")
        )
        verify_binding_within_history(
            runtime, publication["body"], publication["binding"]
        )
        predecessor_sha256 = config_digest(previous)
        if publication["body"]["application_sha256"] != predecessor_sha256:
            raise MessagingConfigError("messaging_republish_conflict")

        if previous["schema"] == APPLICATION_SCHEMA_V4:
            if (
                installation is not None
                or peer_being_refs
                or group_peer_successor is not None
            ):
                raise MessagingConfigError("messaging_republish_conflict")
            return _resign_tribe_publication(
                runtime, root, previous, metadata, publication
            )

        successor = copy.deepcopy(previous)
        replaced = [
            index
            for index, entry in enumerate(successor["authorities"])
            if authority_from_document(entry).manifest.being_ref == being_ref
        ]
        if len(replaced) != 1 or set(previous) != set(successor):
            raise MessagingConfigError("messaging_republish_conflict")
        successor["authorities"][replaced[0]] = copy.deepcopy(current_document)
        if (
            len(set(peer_being_refs)) != len(peer_being_refs)
            or being_ref in peer_being_refs
        ):
            raise MessagingConfigError("messaging_republish_conflict")
        trusted = _runtime_authorities(runtime)
        if group_peer_successor is not None:
            if peer_being_refs:
                raise MessagingConfigError("messaging_republish_peer_conflict")
            document, history = group_peer_successor
            ref, verified = _group_authority_successor(
                runtime, previous, document, history
            )
            # Direct-peer trust must still be updated through native adoption.
            if ref in trusted and _current_epoch(trusted[ref]) != verified.active:
                raise MessagingConfigError("messaging_republish_peer_untrusted")
            index = next(
                i
                for i, row in enumerate(previous["authorities"])
                if row["manifest"]["being_ref"] == ref
            )
            successor["authorities"][index] = copy.deepcopy(dict(document))
            trusted[ref] = verified
        from .runtime import _read_bundle, _safe_file

        bundle = _read_bundle(
            _safe_file(Path(runtime.state_root), bundle_name, must_exist=True)
        )
        known = (
            bundle["sources"]["known_beings"] if bundle["sources"] is not None else []
        )
        for peer in peer_being_refs:
            authority = trusted.get(peer)
            if authority is None:
                raise MessagingConfigError("messaging_republish_peer_untrusted")
            indexes = [
                i
                for i, row in enumerate(previous["authorities"])
                if authority_from_document(row).manifest.being_ref == peer
            ]
            rows = [row for row in known if row["manifest"]["being_ref"] == peer]
            if len(indexes) != 1 or len(rows) != 1:
                raise MessagingConfigError("messaging_republish_conflict")
            old = authority_from_document(previous["authorities"][indexes[0]])
            epochs = (
                (*authority.historical, authority.active)
                if isinstance(authority, RootHistoryAuthority)
                else (authority,)
            )
            anchored = next(
                (
                    epoch
                    for epoch in epochs
                    if epoch.manifest == old.manifest and epoch.state == old.state
                ),
                None,
            )
            if anchored is None or any(
                getattr(anchored, field).get(key) != artifact
                for field in ("credentials", "incarnations")
                for key, artifact in getattr(old, field).items()
            ):
                raise MessagingConfigError("messaging_republish_peer_conflict")
            public = {
                "schema": AUTHORITY_SCHEMA,
                **{
                    key: rows[0][key]
                    for key in (
                        "control_artifacts",
                        "control_head",
                        "manifest",
                        "credentials",
                        "incarnations",
                    )
                },
            }
            if authority_from_document(public) != _current_epoch(authority):
                raise MessagingConfigError("messaging_republish_epoch_mismatch")
            successor["authorities"][indexes[0]] = copy.deepcopy(public)
        if installation is not None:
            accepted = read_document(installation)["document"]
            candidate_authorities = _verified_application_authorities(
                successor, trusted
            )
            for participant, binding in zip(
                accepted["disclosure"]["participants"],
                accepted["acceptance_set"]["bindings"],
                strict=True,
            ):
                if participant != being_ref:
                    _verify_visibility_participant(
                        candidate_authorities,
                        participant,
                        accepted["disclosure"],
                        binding,
                        at_ms=runtime.service.clock(),
                    )
        allowed = {"authorities"}
        if previous["schema"] == APPLICATION_SCHEMA_V3:
            allowed.add("roster")
            retired = {
                (row["manifest"]["being_ref"], body["embodiment_id"], body["body_ref"])
                for row in successor["authorities"]
                for body in row["manifest"]["embodiments"]
                if body["status"] == "retired"
            }
            successor["roster"] = [
                row
                for row in previous["roster"]
                if (row["being_ref"], row["embodiment_id"], row["body_ref"])
                not in retired
            ]
        if any(
            key not in allowed and previous[key] != successor[key] for key in previous
        ):
            raise MessagingConfigError("messaging_republish_conflict")
        if successor == previous:
            installation_result = {"reissued": False}
            if installation is not None:
                installation_result = _reissue_installation(
                    runtime, installation, application_sha256=predecessor_sha256
                )
                _owner_visibility_controller(
                    authorities=_verified_application_authorities(successor, trusted),
                    application_sha256=predecessor_sha256,
                    installation_path=installation,
                    authority=_runtime_authority(runtime),
                    origin=runtime.service.origin,
                    runtime_id=runtime.service.runtime_id,
                    runtime_label=runtime.service.runtime_label,
                    signer_public_key=runtime.service.signer.public_key,
                    clock=runtime.service.clock,
                    catalog_mode="validate",
                )
            return {
                "status": "current",
                "schema": APPLICATION_SCHEMA,
                "application_sha256": predecessor_sha256,
                "generation": publication["body"]["generation"],
                "manifest_revision": current_authority.manifest.value["revision"],
                "installation": installation_result,
            }
        validate_shape(successor)

        generation = "generation-" + secrets.token_hex(16)
        destination = root / generation
        destination.mkdir(mode=0o700)
        # Failed candidate generations are retained for diagnosis, never selected.
        _write(destination, "application.json", canonical_bytes(successor))
        _write(
            destination,
            "binding.json",
            canonical_bytes(create_binding(runtime, successor)),
        )
        client_config = {
            "schema": "dm.local.client-config/v3",
            "capability": successor["client"]["descriptor"],
            "expected_server": dict(runtime.service.origin),
            "runtime_id": runtime.service.runtime_id,
            "runtime_label": runtime.service.runtime_label,
        }
        if read_document(metadata / "client.json") != client_config:
            raise MessagingConfigError("messaging_republish_conflict")
        _write(destination, "client.json", canonical_bytes(client_config))
        _sync(destination)

        successor_sha256 = config_digest(successor)
        temporary = "publication-" + secrets.token_hex(16) + ".json"
        _write(
            root,
            temporary,
            _publication(runtime, successor, generation, predecessor_sha256),
        )
        _sync(root)
        # Check again immediately before the sole visibility transition.
        if (
            read_document(root / "publication.json")["body"]["application_sha256"]
            != predecessor_sha256
        ):
            raise MessagingConfigError("messaging_republish_conflict")
        os.replace(root / temporary, root / "publication.json")
        try:
            _sync(root)
        except OSError:
            raise MessagingConfigError(
                "messaging_published_durability_uncertain"
            ) from None

        installation_result = {"reissued": False}
        if installation is not None:
            installation_result = _reissue_installation(
                runtime, installation, application_sha256=successor_sha256
            )

        # Read back what is now published, verifying against the present epoch, and
        # then prove the installation survives the daemon's own check.
        republished, republished_metadata = read_publication(runtime, root)
        if (
            config_digest(republished) != successor_sha256
            or republished_metadata.name != generation
        ):
            raise MessagingConfigError("messaging_republish_conflict")
        if installation is not None:
            _owner_visibility_controller(
                authorities=_verified_application_authorities(republished, trusted),
                application_sha256=successor_sha256,
                installation_path=Path(installation),
                authority=_runtime_authority(runtime),
                origin=runtime.service.origin,
                runtime_id=runtime.service.runtime_id,
                runtime_label=runtime.service.runtime_label,
                signer_public_key=runtime.service.signer.public_key,
                clock=runtime.service.clock,
                catalog_mode="validate",
            )
        return {
            "status": "republished",
            "schema": APPLICATION_SCHEMA,
            "previous_application_sha256": predecessor_sha256,
            "application_sha256": successor_sha256,
            "generation": generation,
            "manifest_revision": current_authority.manifest.value["revision"],
            "runtime_id": runtime.service.runtime_id,
            "installation": installation_result,
            "peer_being_refs": list(peer_being_refs),
        }
    except MessagingConfigError:
        raise
    except Exception:
        raise MessagingConfigError("messaging_republish_rejected") from None
    finally:
        os.close(descriptor)


def reconfigure_group_routes(
    runtime: HostedRuntime,
    app_directory: Path | str,
    roster: Sequence[Mapping[str, Any]],
    *,
    expected_application_sha256: str,
    installation: Path | None = None,
) -> dict[str, Any]:
    """Publish owner-selected routes without changing membership or history.

    The caller holds the runtime writer with the old sender quiesced. Existing
    rows may change endpoint only. Added bodies must be active under an already
    pinned being and reuse that being's existing transport material. No key,
    capability, authority, membership, store or message is created or replaced.
    """
    import fcntl

    from .messaging_config import APPLICATION_SCHEMA_V3

    root = _directory(app_directory)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if re.fullmatch(r"[0-9a-f]{64}", expected_application_sha256) is None:
            raise MessagingConfigError("messaging_group_routes_conflict")
        selected, metadata = read_publication(runtime, root)
        previous = selected
        already_selected = config_digest(selected) != expected_application_sha256
        if already_selected:
            publication = read_document(root / "publication.json")
            if publication["body"]["predecessor_sha256"] != expected_application_sha256:
                raise MessagingConfigError("messaging_group_routes_conflict")
            previous = read_document(metadata / "predecessor.json")
            verify_binding(
                runtime, previous, read_document(metadata / "predecessor-binding.json")
            )
        if (
            previous["schema"] != APPLICATION_SCHEMA_V3
            or config_digest(previous) != expected_application_sha256
        ):
            raise MessagingConfigError("messaging_group_routes_conflict")
        candidate = copy.deepcopy(previous)
        candidate["roster"] = copy.deepcopy(list(roster))
        validate_shape(candidate)
        old_rows = {
            (row["being_ref"], row["embodiment_id"]): row for row in previous["roster"]
        }
        new_rows = {
            (row["being_ref"], row["embodiment_id"]): row for row in candidate["roster"]
        }
        if (
            len(new_rows) != len(candidate["roster"])
            or not old_rows.keys() <= new_rows.keys()
        ):
            raise MessagingConfigError("messaging_group_routes_conflict")
        authorities = _application_authorities(previous)
        route_ids = set()
        for key, row in new_rows.items():
            route = row["route"]
            authority = authorities.get(row["being_ref"])
            if authority is None or not any(
                member["status"] == "active"
                and member["embodiment_id"] == row["embodiment_id"]
                and member["body_ref"] == row["body_ref"]
                for member in authority.manifest.value["embodiments"]
            ):
                raise MessagingConfigError("messaging_roster_binding_rejected")
            route_id = tuple(
                route[name] for name in ("provider_ref", "route_ref", "key_ref")
            )
            if route_id in route_ids:
                raise MessagingConfigError("messaging_group_routes_conflict")
            route_ids.add(route_id)
            if key in old_rows:
                allowed = copy.deepcopy(old_rows[key])
                allowed["route"]["endpoint"] = route["endpoint"]
                if row != allowed:
                    raise MessagingConfigError("messaging_group_routes_conflict")
            else:
                existing_material = {
                    (old["route"]["secret_file"], old["route"]["secret_sha256"])
                    for old in old_rows.values()
                    if old["being_ref"] == row["being_ref"]
                }
                if (
                    route["secret_file"],
                    route["secret_sha256"],
                ) not in existing_material:
                    raise MessagingConfigError("messaging_group_routes_conflict")
            if (
                hashlib.sha256(
                    protected_read(root / route["secret_file"], size=32)
                ).hexdigest()
                != route["secret_sha256"]
            ):
                raise MessagingConfigError("messaging_key_rejected")
        if already_selected and selected != candidate:
            raise MessagingConfigError("messaging_group_routes_conflict")
        generation = (
            "generation-"
            + config_digest(
                {
                    "predecessor": expected_application_sha256,
                    "successor": config_digest(candidate),
                }
            )[:32]
        )
        if candidate == previous:
            generation = metadata.name
        else:
            destination = root / generation
            if already_selected and destination != metadata:
                raise MessagingConfigError("messaging_group_routes_conflict")
            destination.mkdir(mode=0o700, exist_ok=True)
            _directory(destination)
            entries = {
                "predecessor.json": canonical_bytes(previous),
                "predecessor-binding.json": canonical_bytes(
                    create_binding(runtime, previous)
                ),
                "application.json": canonical_bytes(candidate),
                "binding.json": canonical_bytes(create_binding(runtime, candidate)),
                "client.json": protected_read(metadata / "client.json"),
                "successor.json": _publication(
                    runtime, candidate, generation, expected_application_sha256
                ),
            }
            for name, raw in entries.items():
                _publish_retained_entry(
                    destination, name, raw, error_code="messaging_group_routes_conflict"
                )
            # Reuse the ordinary compositor: real stores, pinned authority,
            # membership, client and all transport material must still validate.
            _compose(runtime, root, candidate, metadata_root=destination)
            _sync(destination)
            if not already_selected:
                temporary = "select-" + generation + ".json"
                _publish_retained_entry(
                    root,
                    temporary,
                    entries["successor.json"],
                    error_code="messaging_group_routes_conflict",
                )
                _sync(root)
                if (
                    config_digest(read_publication(runtime, root)[0])
                    != expected_application_sha256
                ):
                    raise MessagingConfigError("messaging_group_routes_conflict")
                os.replace(root / temporary, root / "publication.json")
                _sync(root)
        visibility = (
            {"reissued": False}
            if installation is None
            else _reissue_installation(
                runtime, installation, application_sha256=config_digest(candidate)
            )
        )
        if read_publication(runtime, root)[0] != candidate:
            raise MessagingConfigError("messaging_group_routes_conflict")
        if installation is not None:
            _owner_visibility_controller(
                authorities=_verified_application_authorities(
                    candidate, _runtime_authorities(runtime)
                ),
                application_sha256=config_digest(candidate),
                installation_path=installation,
                authority=_runtime_authority(runtime),
                origin=runtime.service.origin,
                runtime_id=runtime.service.runtime_id,
                runtime_label=runtime.service.runtime_label,
                signer_public_key=runtime.service.signer.public_key,
                clock=runtime.service.clock,
                catalog_mode="validate",
            )
        return {
            "status": "group-routes-published",
            "generation": generation,
            "predecessor_sha256": expected_application_sha256,
            "application_sha256": config_digest(candidate),
            "installation": visibility,
        }
    except MessagingConfigError:
        raise
    except Exception:
        raise MessagingConfigError("messaging_group_routes_rejected") from None
    finally:
        os.close(fd)


def _keeps_routed_addresses(
    previous: Mapping[str, Any], mailbox: Mapping[str, Any]
) -> bool:
    """Every address routed before is routed once now; endpoints may differ."""
    before = [row["address"] for row in previous.get("routes", [])]
    after = [row["address"] for row in mailbox.get("routes", [])]
    return set(before) <= set(after) and len(set(after)) == len(after)


def configure_group_mailbox(
    runtime: HostedRuntime,
    app_directory: Path | str,
    mailbox: Mapping[str, Any] | None,
    *,
    expected_application_sha256: str,
    installation: Path | None = None,
) -> dict[str, Any]:
    """Publish a group generation that adds, changes or removes its mailbox.

    Same discipline as route maintenance: the caller holds the runtime writer
    with the old sender quiesced; membership, authorities, roster, client,
    keys and stores are unchanged; the previous generation stays retained for
    rollback, and a lost selection acknowledgement recovers the same signed
    generation. `mailbox=None` removes the block (back to reader-gated).

    On a v4 tribe application this is the integrating-role switch
    (specs/tribe-membership.md §6.3): only the mailbox's `listen`,
    `sequence_floor` and `echo` may change, and its `routes` may gain an
    address or change an endpoint; its address, stores and bindings file
    stay, no routed address is dropped, and the block is never removed.
    """
    import fcntl

    from .messaging_config import APPLICATION_SCHEMA_V3, APPLICATION_SCHEMA_V4

    conflict = "messaging_group_mailbox_conflict"
    root = _directory(app_directory)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if re.fullmatch(r"[0-9a-f]{64}", expected_application_sha256) is None:
            raise MessagingConfigError(conflict)
        selected, metadata = read_publication(runtime, root)
        previous = selected
        already_selected = config_digest(selected) != expected_application_sha256
        if already_selected:
            publication = read_document(root / "publication.json")
            if publication["body"]["predecessor_sha256"] != expected_application_sha256:
                raise MessagingConfigError(conflict)
            previous = read_document(metadata / "predecessor.json")
            verify_binding(
                runtime, previous, read_document(metadata / "predecessor-binding.json")
            )
        if (
            previous["schema"] not in (APPLICATION_SCHEMA_V3, APPLICATION_SCHEMA_V4)
            or config_digest(previous) != expected_application_sha256
        ):
            raise MessagingConfigError(conflict)
        if previous["schema"] == APPLICATION_SCHEMA_V4:
            switchable = {"listen", "sequence_floor", "echo", "routes"}
            if (
                mailbox is None
                or any(
                    previous["mailbox"].get(key) != mailbox.get(key)
                    for key in set(previous["mailbox"]) | set(mailbox)
                    if key not in switchable
                )
                or not _keeps_routed_addresses(previous["mailbox"], mailbox)
            ):
                raise MessagingConfigError(conflict)
        candidate = copy.deepcopy(previous)
        candidate.pop("mailbox", None)
        if mailbox is not None:
            candidate["mailbox"] = copy.deepcopy(dict(mailbox))
        validate_shape(candidate)
        if already_selected and selected != candidate:
            raise MessagingConfigError(conflict)
        generation = (
            "generation-"
            + config_digest(
                {
                    "predecessor": expected_application_sha256,
                    "successor": config_digest(candidate),
                }
            )[:32]
        )
        if candidate == previous:
            generation = metadata.name
        else:
            destination = root / generation
            if already_selected and destination != metadata:
                raise MessagingConfigError(conflict)
            destination.mkdir(mode=0o700, exist_ok=True)
            _directory(destination)
            entries = {
                "predecessor.json": canonical_bytes(previous),
                "predecessor-binding.json": canonical_bytes(
                    create_binding(runtime, previous)
                ),
                "application.json": canonical_bytes(candidate),
                "binding.json": canonical_bytes(create_binding(runtime, candidate)),
                "client.json": protected_read(metadata / "client.json"),
                "successor.json": _publication(
                    runtime, candidate, generation, expected_application_sha256
                ),
            }
            for name, raw in entries.items():
                _publish_retained_entry(destination, name, raw, error_code=conflict)
            # The ordinary compositor must accept the candidate, mailbox included.
            _compose(runtime, root, candidate, metadata_root=destination)
            _sync(destination)
            if not already_selected:
                temporary = "select-" + generation + ".json"
                _publish_retained_entry(
                    root, temporary, entries["successor.json"], error_code=conflict
                )
                _sync(root)
                if (
                    config_digest(read_publication(runtime, root)[0])
                    != expected_application_sha256
                ):
                    raise MessagingConfigError(conflict)
                os.replace(root / temporary, root / "publication.json")
                _sync(root)
        visibility = (
            {"reissued": False}
            if installation is None
            else _reissue_installation(
                runtime, installation, application_sha256=config_digest(candidate)
            )
        )
        if read_publication(runtime, root)[0] != candidate:
            raise MessagingConfigError(conflict)
        return {
            "status": "group-mailbox-published",
            "generation": generation,
            "predecessor_sha256": expected_application_sha256,
            "application_sha256": config_digest(candidate),
            "installation": visibility,
        }
    except MessagingConfigError:
        raise
    except Exception:
        raise MessagingConfigError("messaging_group_mailbox_rejected") from None
    finally:
        os.close(fd)


def rebuild_tribe_application(
    runtime: HostedRuntime,
    app_directory: Path | str,
    membership: Mapping[str, Any],
    *,
    expected_application_sha256: str,
    archive_name: str = "archive-group-v3",
    installation: Path | None = None,
) -> dict[str, Any]:
    """Rebuild a v3 group+mailbox application as v4 without losing history.

    specs/tribe-membership.md §7. Under the runtime writer with the unit
    stopped: imports every message the legacy group admitted after the
    mailbox cutover into the mailbox, archives the complete legacy history and
    store files read-only, then publishes the v4 generation (steward key,
    pinned policies, membership store, the same mailbox minus static homes)
    with the v3 generation retained as its predecessor for rollback. Nothing
    is deleted; repeating it recovers the same generation.
    """
    import fcntl

    from .mailbox import MailboxChannel, archive_group_history
    from .messaging_config import APPLICATION_SCHEMA_V3, APPLICATION_SCHEMA_V4

    conflict = "messaging_tribe_rebuild_conflict"
    root = _directory(app_directory)
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}", archive_name) is None:
        raise MessagingConfigError(conflict)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if re.fullmatch(r"[0-9a-f]{64}", expected_application_sha256) is None:
            raise MessagingConfigError(conflict)
        selected, metadata = read_publication(runtime, root)
        previous, previous_metadata = selected, metadata
        already_selected = config_digest(selected) != expected_application_sha256
        if already_selected:
            publication = read_document(root / "publication.json")
            if publication["body"]["predecessor_sha256"] != expected_application_sha256:
                raise MessagingConfigError(conflict)
            previous = read_document(metadata / "predecessor.json")
            verify_binding(
                runtime, previous, read_document(metadata / "predecessor-binding.json")
            )
        if (
            previous["schema"] != APPLICATION_SCHEMA_V3
            or "mailbox" not in previous
            or config_digest(previous) != expected_application_sha256
        ):
            raise MessagingConfigError(conflict)
        archive_dir = root / archive_name
        if not already_selected:
            view = _compose(runtime, root, previous, metadata_root=previous_metadata)
            if view.service.messaging is None:
                raise MessagingConfigError(conflict)
            channel: Any = view.service.messaging.channels[
                previous["tribe"]["channel_id"]
            ]
            if not isinstance(channel, MailboxChannel) or channel.legacy is None:
                raise MessagingConfigError(conflict)
            try:
                receipt = archive_group_history(
                    legacy=channel.legacy,
                    mailbox=channel.mailbox,
                    archive_dir=archive_dir,
                    store_files={
                        name: root / name for name in previous["stores"].values()
                    },
                    floor=int(previous["mailbox"].get("sequence_floor", 0)),
                )
            finally:
                channel.mailbox.close()
                channel.outbox.close()
                if view.mailbox is not None and view.mailbox.directory is not None:
                    view.mailbox.directory.close()
        else:
            from .mailbox import ArchivedHistory

            receipt = dict(ArchivedHistory(archive_dir).receipt)
        mailbox = {
            key: copy.deepcopy(value)
            for key, value in previous["mailbox"].items()
            if key != "homes"
        }
        candidate = {
            "schema": APPLICATION_SCHEMA_V4,
            "relationship_mode": copy.deepcopy(previous["relationship_mode"]),
            "tribe": {
                "channel_id": previous["tribe"]["channel_id"],
                "tribe_ref": previous["tribe"]["policy"]["tribe_ref"],
            },
            "membership": copy.deepcopy(dict(membership)),
            "mailbox": mailbox,
            "archive": {
                "directory": archive_name,
                "receipt_sha256": config_digest(receipt),
                "predecessor_sha256": expected_application_sha256,
            },
            "client": copy.deepcopy(previous["client"]),
        }
        validate_shape(candidate)
        if already_selected and selected != candidate:
            raise MessagingConfigError(conflict)
        generation = (
            "generation-"
            + config_digest(
                {
                    "predecessor": expected_application_sha256,
                    "successor": config_digest(candidate),
                }
            )[:32]
        )
        destination = root / generation
        if already_selected and destination != metadata:
            raise MessagingConfigError(conflict)
        if not already_selected:
            destination.mkdir(mode=0o700, exist_ok=True)
            _directory(destination)
            entries = {
                "predecessor.json": canonical_bytes(previous),
                "predecessor-binding.json": canonical_bytes(
                    create_binding(runtime, previous)
                ),
                "application.json": canonical_bytes(candidate),
                "binding.json": canonical_bytes(create_binding(runtime, candidate)),
                "client.json": protected_read(previous_metadata / "client.json"),
                "successor.json": _publication(
                    runtime, candidate, generation, expected_application_sha256
                ),
            }
            for name, raw in entries.items():
                _publish_retained_entry(destination, name, raw, error_code=conflict)
            # The ordinary compositor must accept the rebuilt application.
            rebuilt = _compose(runtime, root, candidate, metadata_root=destination)
            _close_mailbox(rebuilt)
            _sync(destination)
            temporary = "select-" + generation + ".json"
            _publish_retained_entry(
                root, temporary, entries["successor.json"], error_code=conflict
            )
            _sync(root)
            if (
                config_digest(read_publication(runtime, root)[0])
                != expected_application_sha256
            ):
                raise MessagingConfigError(conflict)
            os.replace(root / temporary, root / "publication.json")
            _sync(root)
        visibility = (
            {"reissued": False}
            if installation is None
            else _reissue_installation(
                runtime, installation, application_sha256=config_digest(candidate)
            )
        )
        if read_publication(runtime, root)[0] != candidate:
            raise MessagingConfigError(conflict)
        return {
            "status": "tribe-application-rebuilt",
            "generation": generation,
            "predecessor_sha256": expected_application_sha256,
            "application_sha256": config_digest(candidate),
            "archive": receipt,
            "installation": visibility,
        }
    except MessagingConfigError:
        raise
    except Exception:
        raise MessagingConfigError("messaging_tribe_rebuild_rejected") from None
    finally:
        os.close(fd)


def admit_group_application(
    runtime: HostedRuntime,
    app_directory: Path | str,
    specification: Mapping[str, Any],
    *,
    expected_application_sha256: str,
    admitted_being_refs: Sequence[str],
    secret_sources: Mapping[str, Path | str],
) -> dict[str, Any]:
    """Publish an exact additive group generation without replacing its client.

    Trusted owner only, under the existing runtime writer and Cluster's revoked
    old-sender barrier. Use a freshly loaded offline owner context, not the
    predecessor's already registered egress controller. Membership and public
    authorities must already be loaded
    and verified; this operation neither authors nor ingests governance. It does
    not publish visibility, select a Cluster application, enable egress or claim
    completed admission. Resume those separately retained effects before start.
    """
    import fcntl

    from .messaging import GroupMessaging
    from .messaging_config import APPLICATION_SCHEMA_V3

    root = _directory(app_directory)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        validate_shape(specification)
        if (
            specification["schema"] != APPLICATION_SCHEMA_V3
            or re.fullmatch(r"[0-9a-f]{64}", expected_application_sha256) is None
            or not admitted_being_refs
            or len(set(admitted_being_refs)) != len(admitted_being_refs)
        ):
            raise MessagingConfigError("messaging_group_admission_conflict")
        application = copy.deepcopy(dict(specification))
        digest = config_digest(application)
        generation = (
            "generation-"
            + config_digest(
                {
                    "predecessor": expected_application_sha256,
                    "successor": digest,
                    "admitted": sorted(admitted_being_refs),
                }
            )[:32]
        )
        destination = root / generation
        selected, metadata = read_publication(runtime, root)
        publication = read_document(root / "publication.json")
        already_selected = config_digest(selected) == digest
        if already_selected:
            if (
                metadata != destination
                or publication["body"]["predecessor_sha256"]
                != expected_application_sha256
            ):
                raise MessagingConfigError("messaging_group_admission_conflict")
            previous = read_document(destination / "predecessor.json")
            verify_binding(
                runtime,
                previous,
                read_document(destination / "predecessor-binding.json"),
            )
            client_bytes = protected_read(metadata / "client.json")
        else:
            if config_digest(selected) != expected_application_sha256:
                raise MessagingConfigError("messaging_group_admission_conflict")
            previous = selected
            client_bytes = protected_read(metadata / "client.json")
        if (
            previous["schema"] != APPLICATION_SCHEMA_V3
            or config_digest(previous) != expected_application_sha256
            or set(previous) != set(application)
            or any(
                previous[key] != application[key]
                for key in previous
                if key not in {"authorities", "relationship_events", "roster"}
            )
            or application["relationship_events"][
                : len(previous["relationship_events"])
            ]
            != previous["relationship_events"]
            or application["roster"][: len(previous["roster"])] != previous["roster"]
            or application["authorities"][: len(previous["authorities"])]
            != previous["authorities"]
        ):
            raise MessagingConfigError("messaging_group_admission_conflict")
        old = _application_authorities(previous)
        current = _application_authorities(application)
        admitted = set(admitted_being_refs)
        if set(current) - set(old) != admitted or any(
            current.get(ref) != authority for ref, authority in old.items()
        ):
            raise MessagingConfigError("messaging_group_admission_conflict")
        added_rows = application["roster"][len(previous["roster"]) :]
        required = {
            (ref, row["embodiment_id"], row["body_ref"])
            for ref in admitted
            for row in current[ref].manifest.value["embodiments"]
            if row["status"] == "active"
        }
        if {
            (row["being_ref"], row["embodiment_id"], row["body_ref"])
            for row in added_rows
        } != required:
            raise MessagingConfigError("messaging_group_admission_conflict")
        old_keys = {row["secret_file"] for row in application_routes(previous)}
        new_keys = {row["route"]["secret_file"] for row in added_rows}
        if old_keys & new_keys or set(secret_sources) != new_keys:
            raise MessagingConfigError("messaging_group_admission_conflict")
        # Resolve current signed membership before writing any candidate keys.
        relationships = runtime.service.relationships
        if relationships is None or relationships.authority_resolver is None:
            raise MessagingConfigError("messaging_relationship_composition_rejected")
        with relationships.store.authorization_view(
            at_ms=runtime.service.clock(), card_verifier=relationships.card_verifier
        ) as view:
            snapshot = view.snapshot(application["tribe"]["policy"]["tribe_ref"])
            if {
                row["principal_id"]
                for row in snapshot.value["members"]
                if row["state"] == "active"
            } != set(current):
                raise MessagingConfigError("messaging_group_admission_conflict")
        for ref, authority in current.items():
            if _current_epoch(relationships.authority_resolver(ref)) != authority:
                raise MessagingConfigError("messaging_relationship_authority_mismatch")
        key_bytes = {}
        for row in added_rows:
            route = row["route"]
            raw = protected_read(secret_sources[route["secret_file"]], size=32)
            if hashlib.sha256(raw).hexdigest() != route["secret_sha256"]:
                raise MessagingConfigError("messaging_key_rejected")
            key_bytes[route["secret_file"]] = raw

        def retained_write(directory: Path, name: str, raw: bytes) -> None:
            _publish_retained_entry(
                directory, name, raw, error_code="messaging_group_admission_conflict"
            )

        destination.mkdir(mode=0o700, exist_ok=True)
        _directory(destination)
        retained_write(destination, "predecessor.json", canonical_bytes(previous))
        retained_write(
            destination,
            "predecessor-binding.json",
            canonical_bytes(create_binding(runtime, previous)),
        )
        retained_write(destination, "application.json", canonical_bytes(application))
        retained_write(
            destination,
            "binding.json",
            canonical_bytes(create_binding(runtime, application)),
        )
        retained_write(destination, "client.json", client_bytes)
        retained_write(
            destination,
            "successor.json",
            _publication(runtime, application, generation, expected_application_sha256),
        )
        key_stage = destination / "transport-staging"
        key_stage.mkdir(mode=0o700, exist_ok=True)
        _directory(key_stage)
        for name, raw in key_bytes.items():
            target = root / name
            if target.exists() or target.is_symlink():
                if protected_read(target, size=32) != raw:
                    raise MessagingConfigError("messaging_group_admission_conflict")
            else:
                # Caller-chosen route names must never define a cleanup prefix
                # in the root that also contains preserved historical keys.
                stage_name = hashlib.sha256(name.encode()).hexdigest() + ".key"
                retained_write(key_stage, stage_name, raw)
                _publish(key_stage / stage_name, target)
        # Reconcile both sides of a cross-directory rename even when its target
        # was already visible after a lost reply or interrupted first attempt.
        _sync(key_stage)
        _sync(destination)
        _sync(root)
        composed = _compose(runtime, root, application, metadata_root=destination)
        messaging = composed.service.messaging
        if messaging is None:
            raise MessagingConfigError("messaging_group_admission_conflict")
        from .mailbox import tribe_group

        group = tribe_group(messaging.channels[application["tribe"]["channel_id"]])
        if not isinstance(group, GroupMessaging):
            raise MessagingConfigError("messaging_group_admission_conflict")
        roster = group.receiving_roster()
        # Signed audience includes active bodies without a configured carrier.
        # Preserve that explicit unavailability for existing members; adding a
        # member must not require reviving unrelated historical bodies. The
        # prefix and complete new-member inventory were checked above.
        if not {
            (row["being_ref"], row["embodiment_id"]) for row in application["roster"]
        } <= {(row["being_ref"], row["embodiment_id"]) for row in roster["audience"]}:
            raise MessagingConfigError("messaging_group_admission_conflict")
        if not already_selected:
            temporary = "select-" + generation + ".json"
            retained_write(
                root, temporary, protected_read(destination / "successor.json")
            )
            _sync(root)
            latest, _ = read_publication(runtime, root)
            if config_digest(latest) != expected_application_sha256:
                raise MessagingConfigError("messaging_group_admission_conflict")
            os.replace(root / temporary, root / "publication.json")
        try:
            _sync(root)
        except OSError:
            raise MessagingConfigError(
                "messaging_published_durability_uncertain"
            ) from None
        load_application(runtime, root)
        return {
            "status": "current" if already_selected else "group-application-published",
            "application_sha256": digest,
            "predecessor_sha256": expected_application_sha256,
            "generation": generation,
            "admitted_being_refs": sorted(admitted),
        }
    finally:
        os.close(fd)


def _group_visibility_context(
    runtime: HostedRuntime, app_directory: Path | str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Read current owner selection and actual verified group membership only."""
    from .messaging_config import APPLICATION_SCHEMA_V3

    application, _ = read_publication(runtime, _directory(app_directory))
    ordinary = runtime.service.relationships
    if (
        application["schema"] != APPLICATION_SCHEMA_V3
        or ordinary is None
        or ordinary.authority_resolver is None
        or application["relationship_mode"]
        != {
            "mode": "shared",
            "runtime_id": runtime.service.runtime_id,
            "state_root": str(runtime.state_root),
            "store_filename": ordinary.store.path.name,
        }
        or ordinary.store.path != runtime.state_root / ordinary.store.path.name
    ):
        raise MessagingConfigError("messaging_group_visibility_context_rejected")
    with ordinary.store.authorization_view(
        at_ms=runtime.service.clock(), card_verifier=ordinary.card_verifier
    ) as view:
        snapshot = view.snapshot(application["tribe"]["policy"]["tribe_ref"])
    members = {
        row["principal_id"]: row
        for row in snapshot.value["members"]
        if row["state"] == "active"
    }
    authorities = _application_authorities(application)
    owner = _runtime_epoch(runtime).manifest.being_ref
    if (
        set(members) != set(authorities)
        or owner not in members
        or authorities.get(owner) != _runtime_epoch(runtime)
        or members[owner]["membership_ref"]
        != application["tribe"]["policy"]["membership_ref"]
        or any(
            _current_epoch(ordinary.authority_resolver(ref)) != authority
            for ref, authority in authorities.items()
        )
    ):
        raise MessagingConfigError("messaging_group_visibility_context_rejected")
    return application, members


def group_visibility_disclosure(
    runtime: HostedRuntime,
    app_directory: Path | str,
    *,
    approved_destination: Mapping[str, Any],
    issued_at_ms: int,
    local_being_ref: str | None = None,
) -> dict[str, Any]:
    """Derive one exact group disclosure from a trusted owner's frozen intent.

    The destination must come from the receiving owner's approved configuration,
    never from a peer's proposed payload. A foreign local_being_ref is useful
    only to verify that participant's proposal before signing with this owner.
    This public reader neither signs nor publishes nor changes membership.
    """
    from .mandatory_echo import validate_policy
    from .native_egress import PORTABLE_VISIBILITY_SCOPE_RISKS, VISIBILITY_SCOPE_RISKS
    from .telegram_mirror import REPRESENTATIONS

    application, members = _group_visibility_context(runtime, app_directory)
    destination = dict(approved_destination)
    portable = "publication" in destination
    try:
        if portable:
            if set(destination) != {"publication", "representation"}:
                raise ValueError
            validate_policy(
                {
                    "schema": "daimon-visibility-policy/v3",
                    "generation": 1,
                    "origin": "owner-disclosure-validation",
                    "acceptance_digest": "0" * 64,
                    "proof_key_id": "validation-only",
                    **destination,
                }
            )
        elif (
            set(destination) != {"bot_id", "chat_id", "topic_id", "representation"}
            or type(destination["bot_id"]) is not int
            or not 0 < destination["bot_id"] < 2**52
            or type(destination["chat_id"]) is not int
            or not 0 < abs(destination["chat_id"]) < 2**52
            or (
                destination["topic_id"] is not None
                and (
                    type(destination["topic_id"]) is not int
                    or not 0 < destination["topic_id"] < 2**52
                )
            )
            or not isinstance(destination["representation"], str)
            or destination["representation"] not in REPRESENTATIONS
        ):
            raise ValueError
        if (
            type(issued_at_ms) is not int
            or not 0 <= issued_at_ms <= runtime.service.clock()
            or issued_at_ms >= 2**52
        ):
            raise ValueError
    except ValueError:
        raise MessagingConfigError(
            "messaging_group_visibility_disclosure_rejected"
        ) from None
    owner = _runtime_epoch(runtime).manifest.being_ref
    local = owner if local_being_ref is None else local_being_ref
    if not isinstance(local, str) or local not in members:
        raise MessagingConfigError("messaging_group_visibility_disclosure_rejected")
    participants = sorted(members)
    scope = {
        "mode": "all-inter-daimon-communications",
        "channels": [
            {
                "channel_id": application["tribe"]["channel_id"],
                "direction": "group",
                "local_being_ref": local,
                "tribe_ref": application["tribe"]["policy"]["tribe_ref"],
                "membership_ref": members[local]["membership_ref"],
                "participants": participants,
            }
        ],
        "projected_content": "complete-plaintext-content-and-metadata",
    }
    return {
        "schema": "dm.messaging.visibility-disclosure/v2"
        if portable
        else "dm.messaging.visibility-disclosure/v1",
        "issued_at_ms": issued_at_ms,
        "destination": destination,
        "scope": scope,
        "scope_sha256": config_digest(scope),
        "participants": participants,
        "risk": (
            PORTABLE_VISIBILITY_SCOPE_RISKS if portable else VISIBILITY_SCOPE_RISKS
        )["all-inter-daimon-communications"],
    }


def accept_group_visibility(
    runtime: HostedRuntime,
    app_directory: Path | str,
    disclosure: Mapping[str, Any],
    *,
    approved_destination: Mapping[str, Any],
) -> dict[str, Any]:
    """Sign only this being's exact approved disclosure as a trusted owner.

    Existing members and an enrolled newcomer use the same signature format.
    The actual group application/membership must already be selected offline.
    A remote proposal is data: it cannot select a destination, omit members,
    change the Tribe or name a fictitious local membership/channel.
    """
    _verify_group_visibility_disclosure(
        runtime, app_directory, disclosure, approved_destination=approved_destination
    )
    return create_binding(runtime, disclosure)


def _verify_group_visibility_disclosure(
    runtime: HostedRuntime,
    app_directory: Path | str,
    disclosure: Mapping[str, Any],
    *,
    approved_destination: Mapping[str, Any],
) -> None:
    try:
        channels = disclosure["scope"]["channels"]
        if not isinstance(channels, list) or len(channels) != 1:
            raise ValueError()
        expected = group_visibility_disclosure(
            runtime,
            app_directory,
            approved_destination=approved_destination,
            issued_at_ms=disclosure["issued_at_ms"],
            local_being_ref=channels[0]["local_being_ref"],
        )
        if disclosure != expected:
            raise ValueError()
    except (KeyError, TypeError, ValueError):
        raise MessagingConfigError(
            "messaging_group_visibility_disclosure_rejected"
        ) from None


def publish_group_visibility(
    runtime: HostedRuntime,
    app_directory: Path | str,
    installation: Path,
    disclosure: Mapping[str, Any],
    bindings: Sequence[Mapping[str, Any]],
    *,
    expected_installation_sha256: str | None,
    initial_configuration: Mapping[str, Any] | None = None,
    replacement_configuration: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Select fully accepted group visibility under the trusted offline writer.

    Existing owners preserve their keys and history. An explicit replacement
    selects an accepted portable destination without recreating the installation.
    A genuine first installation uses the owner's separately approved
    destination/secrets/qualification; it does not overwrite a native baseline.
    No probe, message, membership, egress selection or model is started here.
    """
    import fcntl

    from .native_egress import _SAFE_LEAF, load_owner_visibility

    root = _directory(installation.parent)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        application, _, publication = _read_verified_publication(
            _directory(app_directory),
            lambda document, binding: verify_binding(runtime, document, binding),
        )
        app_digest = config_digest(application)
        operation = root / (
            ".group-visibility-"
            + config_digest(
                {
                    "application": app_digest,
                    "disclosure": disclosure,
                    "predecessor": expected_installation_sha256,
                    **(
                        {"replacement_configuration": replacement_configuration}
                        if replacement_configuration is not None
                        else {}
                    ),
                }
            )
        )
        selected = (
            read_document(installation)
            if installation.exists() or installation.is_symlink()
            else None
        )
        prior = None
        if expected_installation_sha256 is None:
            if (
                initial_configuration is None
                or "destination" not in initial_configuration
                or replacement_configuration is not None
            ):
                raise MessagingConfigError("messaging_group_visibility_conflict")
            approved_destination = initial_configuration["destination"]
            portable = (
                isinstance(approved_destination, Mapping)
                and "publication" in approved_destination
            )
            qualifier = "publication_backend" if portable else "telegram_qualification"
            if set(initial_configuration) != {"destination", "secrets", qualifier}:
                raise MessagingConfigError("messaging_group_visibility_conflict")
            references = initial_configuration["secrets"]
            secret_fields = (
                {"proof_key_file"}
                if portable
                else {"telegram_token_file", "telegram_token_sha256", "proof_key_file"}
            )
            secret_files = (
                ("proof_key_file",)
                if portable
                else ("telegram_token_file", "proof_key_file")
            )
            if (
                not isinstance(references, Mapping)
                or set(references) != secret_fields
                or any(
                    not isinstance(references[name], str)
                    or _SAFE_LEAF.fullmatch(references[name]) is None
                    for name in secret_files
                )
            ):
                raise MessagingConfigError("messaging_group_visibility_conflict")
            # Complete native validation verifies private references before publication.
            proof_key = protected_read(root / references["proof_key_file"], size=32)
            generation = 1
            base = {
                "schema": "dm.messaging.visibility-installation/v2"
                if portable
                else "dm.messaging.visibility-installation/v1",
                "runtime_id": runtime.service.runtime_id,
                "secrets": copy.deepcopy(references),
                qualifier: copy.deepcopy(initial_configuration[qualifier]),
                "policy": {
                    "schema": "daimon-visibility-policy/v3"
                    if portable
                    else "daimon-visibility-policy/v2",
                    "origin": "owner-signed-installation",
                    **approved_destination,
                    "proof_key_id": "sha256:" + hashlib.sha256(proof_key).hexdigest(),
                },
            }
        else:
            if (
                initial_configuration is not None
                or re.fullmatch(r"[0-9a-f]{64}", expected_installation_sha256) is None
                or selected is None
            ):
                raise MessagingConfigError("messaging_group_visibility_conflict")
            if config_digest(selected["document"]) == expected_installation_sha256:
                prior = selected
            elif operation.exists():
                prior = read_document(_directory(operation) / "predecessor.json")
            else:
                raise MessagingConfigError("messaging_group_visibility_conflict")
            previous = prior["document"]
            if config_digest(previous) != expected_installation_sha256:
                raise MessagingConfigError("messaging_group_visibility_conflict")
            approved_destination = previous["disclosure"]["destination"]
            generation = previous["generation"] + 1
            base = copy.deepcopy(previous)
            if replacement_configuration is not None:
                if (
                    set(replacement_configuration)
                    != {"destination", "publication_backend"}
                    or not isinstance(replacement_configuration["destination"], Mapping)
                    or "publication" not in replacement_configuration["destination"]
                ):
                    raise MessagingConfigError("messaging_group_visibility_conflict")
                approved_destination = replacement_configuration["destination"]
                # Retain the original private proof key; retired Telegram material
                # remains in the authenticated predecessor, never in the new policy.
                base["schema"] = "dm.messaging.visibility-installation/v2"
                base["secrets"] = {
                    "proof_key_file": previous["secrets"]["proof_key_file"]
                }
                base.pop("telegram_qualification", None)
                base["publication_backend"] = copy.deepcopy(
                    replacement_configuration["publication_backend"]
                )
                base["policy"] = {
                    "schema": "daimon-visibility-policy/v3",
                    "origin": "owner-signed-installation",
                    **approved_destination,
                    "proof_key_id": previous["policy"]["proof_key_id"],
                }

        _verify_group_visibility_disclosure(
            runtime,
            app_directory,
            disclosure,
            approved_destination=approved_destination,
        )
        owner = _runtime_epoch(runtime).manifest.being_ref
        if disclosure["scope"]["channels"][0]["local_being_ref"] != owner:
            raise MessagingConfigError("messaging_group_visibility_conflict")
        ordinary = runtime.service.relationships
        if ordinary is None or ordinary.store.authority_resolver is None:
            raise MessagingConfigError("messaging_group_visibility_context_rejected")
        authorities = {}
        for ref, pinned in _application_authorities(application).items():
            authority = ordinary.store.authority_resolver(ref)
            if (
                not isinstance(authority, (RootAuthority, RootHistoryAuthority))
                or _current_epoch(authority) != pinned
            ):
                raise MessagingConfigError("messaging_relationship_authority_mismatch")
            authorities[ref] = authority

        def validate(envelope: Mapping[str, Any], expected_app: str) -> None:
            load_owner_visibility(
                envelope,
                directory=root,
                expected_application_sha256=expected_app,
                verify_owner_binding=lambda document, binding: verify_binding(
                    runtime, document, binding
                ),
                verify_participant_binding=lambda actor, document, binding: (
                    _verify_visibility_participant(
                        authorities,
                        actor,
                        document,
                        binding,
                        at_ms=runtime.service.clock(),
                    )
                ),
                clock=runtime.service.clock,
                catalog_mode="validate",
            )

        acceptance_by_being = {}
        for binding in bindings:
            actor = binding["body"]["being_ref"]
            if actor not in authorities or actor in acceptance_by_being:
                raise MessagingConfigError(
                    "messaging_group_visibility_acceptance_rejected"
                )
            _verify_visibility_participant(
                authorities, actor, disclosure, binding, at_ms=runtime.service.clock()
            )
            acceptance_by_being[actor] = copy.deepcopy(binding)
        if set(acceptance_by_being) != set(disclosure["participants"]):
            raise MessagingConfigError("messaging_group_visibility_acceptance_missing")
        acceptance = {
            "schema": "dm.messaging.visibility-acceptance-set/v1",
            "disclosure_sha256": config_digest(disclosure),
            "bindings": [
                acceptance_by_being[ref] for ref in disclosure["participants"]
            ],
        }
        if prior is not None:
            previous = prior["document"]
            old_participants = set(previous["disclosure"]["participants"])
            new_participants = set(disclosure["participants"])
            if not (
                old_participants <= new_participants
                if replacement_configuration is not None
                else old_participants < new_participants
            ):
                raise MessagingConfigError("messaging_group_visibility_conflict")
            old_shape = copy.deepcopy(dict(disclosure))
            old_shape["issued_at_ms"] = previous["disclosure"]["issued_at_ms"]
            old_shape["participants"] = previous["disclosure"]["participants"]
            old_shape["scope"]["channels"][0]["participants"] = old_shape[
                "participants"
            ]
            old_shape["scope_sha256"] = config_digest(old_shape["scope"])
            if replacement_configuration is not None:
                old_shape["destination"] = previous["disclosure"]["destination"]
                old_shape["schema"] = previous["disclosure"]["schema"]
                old_shape["risk"] = previous["disclosure"]["risk"]
            if (
                old_shape != previous["disclosure"]
                or disclosure["issued_at_ms"] < old_shape["issued_at_ms"]
            ):
                raise MessagingConfigError("messaging_group_visibility_conflict")
            allowed_previous = {app_digest}
            predecessor = publication["body"]["predecessor_sha256"]
            if predecessor is not None:
                allowed_previous.add(predecessor)
            if prior["document"]["application_sha256"] not in allowed_previous:
                raise MessagingConfigError("messaging_group_visibility_conflict")
            validate(prior, prior["document"]["application_sha256"])
        document = {
            **base,
            "generation": generation,
            "application_sha256": app_digest,
            "disclosure": copy.deepcopy(dict(disclosure)),
            "acceptance_set": acceptance,
            "policy": {
                **base["policy"],
                "generation": generation,
                "acceptance_digest": config_digest(acceptance),
            },
        }
        envelope = {"document": document, "binding": create_binding(runtime, document)}
        if selected not in (prior, envelope):
            raise MessagingConfigError("messaging_group_visibility_conflict")
        validate(envelope, app_digest)
        operation.mkdir(mode=0o700, exist_ok=True)
        _directory(operation)
        if prior is not None:
            # Preserve and authenticate the exact preimage even after a lost
            # acknowledgment left the successor selected on disk.
            _publish_retained_entry(
                operation,
                "predecessor.json",
                canonical_bytes(prior),
                error_code="messaging_group_visibility_conflict",
            )
        candidate = operation / "candidate.json"
        _publish_retained_entry(
            operation,
            candidate.name,
            canonical_bytes(envelope),
            error_code="messaging_group_visibility_conflict",
        )
        staged = operation / "selection.json"
        if selected != envelope:
            _publish_retained_entry(
                operation,
                staged.name,
                canonical_bytes(envelope),
                error_code="messaging_group_visibility_conflict",
            )
        # Make the retained recovery directory durable before exposing its
        # successor. A rejected input never becomes an immutable candidate.
        _sync(operation)
        _sync(root)
        latest_app, _ = read_publication(runtime, _directory(app_directory))
        current = (
            read_document(installation)
            if installation.exists() or installation.is_symlink()
            else None
        )
        if config_digest(latest_app) != app_digest or current != selected:
            raise MessagingConfigError("messaging_group_visibility_conflict")
        if selected == envelope:
            _sync(operation)
            _sync(root)
            return {"status": "current", "installation_sha256": config_digest(document)}
        os.replace(staged, installation)
        _sync(operation)
        try:
            _sync(root)
        except OSError:
            raise MessagingConfigError(
                "messaging_published_durability_uncertain"
            ) from None
        return {
            "status": "group-visibility-selected",
            "installation_sha256": config_digest(document),
        }
    finally:
        os.close(fd)


def replace_native_visibility_destination(
    runtime: HostedRuntime,
    installation: Path,
    configuration: Mapping[str, Any],
    *,
    expected_installation_sha256: str,
    bundle_name: str = "runtime.json",
    select_private_sibling: bool = False,
) -> dict[str, Any]:
    """Select whole-scope native publication or add one exact private pair.

    The caller holds the native runtime lock. The approved destination and
    backend are owner-local inputs. The selected bundle and exact predecessor
    pin the scope, sole participating being and retained journal proof key.
    """
    conflict = "messaging_native_visibility_destination_conflict"
    if (
        Path(bundle_name).name != bundle_name
        or re.fullmatch(r"[0-9a-f]{64}", expected_installation_sha256) is None
        or not isinstance(configuration, Mapping)
    ):
        raise MessagingConfigError(conflict)

    root = _directory(installation.parent)
    authority = _runtime_epoch(runtime)
    owner = authority.manifest.being_ref
    bundle_digest = config_digest(read_document(runtime.state_root / bundle_name))

    def validate(path: Path, document: Mapping[str, Any]) -> None:
        controller = _owner_visibility_controller(
            authorities={owner: authority},
            application_sha256=bundle_digest,
            installation_path=path,
            authority=_runtime_authority(runtime),
            origin=runtime.service.origin,
            runtime_id=runtime.service.runtime_id,
            runtime_label=runtime.service.runtime_label,
            signer_public_key=runtime.service.signer.public_key,
            clock=runtime.service.clock,
            catalog_mode="validate",
        )
        if controller.installation_digest != config_digest(document):
            raise MessagingConfigError(conflict)

    selected = read_document(installation)
    current = selected["document"]
    validate(installation, current)
    backup_kind = (
        ".pre-private-sibling-" if select_private_sibling else ".pre-portable-"
    )
    backup = installation.name + backup_kind + expected_installation_sha256
    already_selected = config_digest(current) != expected_installation_sha256
    predecessor = read_document(root / backup) if already_selected else selected
    previous = predecessor["document"]
    if (
        config_digest(previous) != expected_installation_sha256
        or previous["disclosure"]["participants"] != [owner]
        or previous["disclosure"]["scope"]["mode"]
        != "all-inter-daimon-and-sibling-conversations"
    ):
        raise MessagingConfigError(conflict)

    if already_selected:
        # The selected installation was independently validated. Authenticate
        # the exact predecessor without reopening retired Telegram custody.
        verify_binding(runtime, previous, predecessor["binding"])
    if select_private_sibling:
        document = _private_sibling_visibility_successor(
            runtime, authority, previous, configuration
        )
    else:
        document = _native_visibility_destination_successor(
            runtime, previous, configuration, current if already_selected else None
        )
    result = {
        "status": (
            "private-sibling-visibility-selected"
            if select_private_sibling
            else "native-visibility-selected"
        ),
        "installation_sha256": config_digest(document),
        "generation": document["generation"],
        "previous_installation_backup": backup,
    }
    if already_selected:
        if current != document:
            raise MessagingConfigError(conflict)
        _sync(root)
        return {**result, "status": "unchanged"}

    envelope = {"document": document, "binding": create_binding(runtime, document)}
    candidate = root / (installation.name + ".portable-candidate")
    try:
        # A crash before rename can leave only this unselected candidate.
        candidate.unlink(missing_ok=True)
        _write(root, candidate.name, canonical_bytes(envelope))
        validate(candidate, document)
        _publish_retained_entry(
            root, backup, canonical_bytes(predecessor), error_code=conflict
        )
        if read_document(installation) != selected:
            raise MessagingConfigError(conflict)
        os.replace(candidate, installation)
        try:
            _sync(root)
        except OSError:
            raise MessagingConfigError(
                "messaging_published_durability_uncertain"
            ) from None
    finally:
        candidate.unlink(missing_ok=True)
    return result


def install_private_sibling_visibility(
    runtime: HostedRuntime,
    installation: Path,
    configuration: Mapping[str, Any],
    *,
    bundle_name: str = "runtime.json",
) -> dict[str, Any]:
    """Install the first owner-signed visibility for one exact sibling pair."""
    from .native_egress import PORTABLE_VISIBILITY_SCOPE_RISKS, PRIVATE_SIBLING_SCOPE

    conflict = "messaging_native_visibility_destination_conflict"
    if Path(bundle_name).name != bundle_name or not isinstance(configuration, Mapping):
        raise MessagingConfigError(conflict)
    root = _directory(installation.parent)
    authority = _runtime_epoch(runtime)
    owner = authority.manifest.being_ref
    bundle_digest = config_digest(read_document(runtime.state_root / bundle_name))
    # Verify the requested pair and both current credentials before writing.
    route = _private_sibling_visibility_successor(
        runtime, authority, {"policy": {"proof_key_id": "unselected"}}, configuration
    )["private_sibling_visibility"]
    scope = {
        "mode": PRIVATE_SIBLING_SCOPE,
        "channels": [],
        "projected_content": "complete-plaintext-content-and-metadata",
    }
    proof_name = installation.name + ".proof-key"
    current = None
    if installation.exists() or installation.is_symlink():
        current = read_document(installation)
        previous = current["document"]
        if (
            previous.get("private_sibling_visibility") != route
            or previous.get("disclosure", {}).get("scope") != scope
        ):
            raise MessagingConfigError(conflict)
    proof = root / proof_name
    if not proof.exists() and current is None:
        _publish_retained_entry(
            root, proof_name, secrets.token_bytes(32), error_code=conflict
        )
    proof_key = protected_read(proof, size=32)
    if len(proof_key) != 32:
        raise MessagingConfigError(conflict)
    disclosure = {
        "schema": "dm.messaging.visibility-disclosure/v2",
        "issued_at_ms": runtime.service.clock(),
        "destination": route["destination"],
        "scope": scope,
        "scope_sha256": config_digest(scope),
        "participants": [owner],
        "risk": PORTABLE_VISIBILITY_SCOPE_RISKS[PRIVATE_SIBLING_SCOPE],
    }
    acceptance = {
        "schema": "dm.messaging.visibility-acceptance-set/v1",
        "disclosure_sha256": config_digest(disclosure),
        "bindings": [create_binding(runtime, disclosure)],
    }
    document = {
        "schema": "dm.messaging.visibility-installation/v2",
        "generation": 1,
        "runtime_id": runtime.service.runtime_id,
        "application_sha256": bundle_digest,
        "disclosure": disclosure,
        "acceptance_set": acceptance,
        "policy": {
            **route["destination"],
            "schema": "daimon-visibility-policy/v3",
            "generation": 1,
            "origin": "owner-signed-installation",
            "acceptance_digest": config_digest(acceptance),
            "proof_key_id": "sha256:" + hashlib.sha256(proof_key).hexdigest(),
        },
        "secrets": {"proof_key_file": proof_name},
        "publication_backend": route["publication_backend"],
        "private_sibling_visibility": route,
    }

    def verify(path: Path, expected: Mapping[str, Any]) -> None:
        controller = _owner_visibility_controller(
            authorities={owner: authority},
            application_sha256=bundle_digest,
            installation_path=path,
            authority=_runtime_authority(runtime),
            origin=runtime.service.origin,
            runtime_id=runtime.service.runtime_id,
            runtime_label=runtime.service.runtime_label,
            signer_public_key=runtime.service.signer.public_key,
            clock=runtime.service.clock,
            catalog_mode="validate",
        )
        if controller.installation_digest != config_digest(expected):
            raise MessagingConfigError(conflict)

    if current is not None:
        verify(installation, previous)
        return {"status": "unchanged", "installation_sha256": config_digest(previous)}
    raw = canonical_bytes(
        {"document": document, "binding": create_binding(runtime, document)}
    )
    candidate = root / (installation.name + ".initial-candidate")
    try:
        candidate.unlink(missing_ok=True)
        _write(root, candidate.name, raw)
        verify(candidate, document)
        _publish_retained_entry(root, installation.name, raw, error_code=conflict)
    finally:
        candidate.unlink(missing_ok=True)
    return {
        "status": "private-sibling-visibility-installed",
        "installation_sha256": config_digest(document),
    }


def _private_sibling_visibility_successor(
    runtime: HostedRuntime,
    authority: RootAuthority,
    previous: dict[str, Any],
    configuration: Mapping[str, Any],
) -> dict[str, Any]:
    from .identity import verify_embodiment_credential, verify_incarnation_authorization
    from .native_egress import _private_sibling_visibility

    conflict = "messaging_native_visibility_destination_conflict"
    route = copy.deepcopy(dict(configuration))
    selection = _private_sibling_visibility(
        route,
        owner_embodiment=runtime.service.origin["embodiment_id"],
        base_policy=previous["policy"],
    )
    primary = previous.get("private_sibling_visibility")
    additional = previous.get("additional_private_sibling_visibility", [])
    if primary is not None and any(
        item["embodiments"] == route["embodiments"] for item in (primary, *additional)
    ):
        raise MessagingConfigError(conflict)
    now = runtime.service.clock()
    for embodiment in sorted(selection.embodiments):
        member = authority.manifest.member(embodiment)
        if member["status"] != "active":
            raise MessagingConfigError(conflict)
        credential = authority.credentials[member["embodiment_credential_id"]]
        body = verify_embodiment_credential(credential, authority.state, at_ms=now)
        verify_incarnation_authorization(
            authority.incarnations[member["incarnation_authorization_id"]],
            credential,
            authority.state,
            at_ms=now,
        )
        if not {"dm.we", "messages"} <= set(body["purposes"]):
            raise MessagingConfigError(conflict)
    # Keep prior descriptor bytes and their derived policies intact.
    if primary is None:
        return {**previous, "private_sibling_visibility": route}
    return {**previous, "additional_private_sibling_visibility": [*additional, route]}


def _native_visibility_destination_successor(
    runtime: HostedRuntime,
    previous: dict[str, Any],
    configuration: Mapping[str, Any],
    current: dict[str, Any] | None,
) -> dict[str, Any]:
    from .native_egress import PORTABLE_VISIBILITY_SCOPE_RISKS

    conflict = "messaging_native_visibility_destination_conflict"
    if (
        previous["policy"]["schema"] != "daimon-visibility-policy/v2"
        or set(configuration) != {"destination", "publication_backend"}
        or not isinstance(configuration["destination"], Mapping)
        or set(configuration["destination"]) != {"publication", "representation"}
    ):
        raise MessagingConfigError(conflict)
    old_disclosure = previous["disclosure"]
    now = runtime.service.clock()
    issued_at_ms = current["disclosure"]["issued_at_ms"] if current is not None else now
    if not old_disclosure["issued_at_ms"] <= issued_at_ms <= now:
        raise MessagingConfigError(conflict)
    destination = copy.deepcopy(dict(configuration["destination"]))
    disclosure = {
        **old_disclosure,
        "schema": "dm.messaging.visibility-disclosure/v2",
        "issued_at_ms": issued_at_ms,
        "destination": destination,
        "risk": PORTABLE_VISIBILITY_SCOPE_RISKS[old_disclosure["scope"]["mode"]],
    }
    generation = previous["generation"] + 1
    if current is not None:
        acceptance = current["acceptance_set"]
    else:
        acceptance = {
            "schema": "dm.messaging.visibility-acceptance-set/v1",
            "disclosure_sha256": config_digest(disclosure),
            "bindings": [create_binding(runtime, disclosure)],
        }
    document = {
        **previous,
        "schema": "dm.messaging.visibility-installation/v2",
        "generation": generation,
        "disclosure": disclosure,
        "acceptance_set": acceptance,
        "policy": {
            **destination,
            "schema": "daimon-visibility-policy/v3",
            "generation": generation,
            "origin": previous["policy"]["origin"],
            "acceptance_digest": config_digest(acceptance),
            "proof_key_id": previous["policy"]["proof_key_id"],
        },
        "secrets": {"proof_key_file": previous["secrets"]["proof_key_file"]},
        "publication_backend": copy.deepcopy(configuration["publication_backend"]),
    }
    del document["telegram_qualification"]
    return document


def visibility_presentation(
    runtime: HostedRuntime,
    app_directory: Path | None,
    installation: Path,
    *,
    command: str,
    representation: str | None = None,
    proposal: Mapping[str, Any] | None = None,
    bundle_name: str = "runtime.json",
) -> dict[str, Any]:
    """Offline same-audience successor, signed by each existing participant.

    Propose/accept/apply require the existing runtime lock. The old installation
    is authenticated first. Only issued time and versioned representation may
    change in the shared disclosure; credentials, audience, channels, stores,
    keys, qualification and retained proof bytes remain in their existing homes.
    """
    from .telegram_mirror import REPRESENTATIONS

    root = _directory(installation.parent)
    authorities: dict[str, RootAuthority | RootHistoryAuthority]
    if app_directory is None:
        if Path(bundle_name).name != bundle_name:
            raise MessagingConfigError("messaging_visibility_presentation_invalid")
        application_sha256 = config_digest(
            read_document(runtime.state_root / bundle_name)
        )
        authority = _runtime_epoch(runtime)
        authorities = {authority.manifest.being_ref: authority}
    else:
        application, _ = read_publication(runtime, _directory(app_directory))
        application_sha256 = config_digest(application)
        authorities = _verified_application_authorities(
            application, _runtime_authorities(runtime)
        )
    previous_envelope = read_document(installation)
    previous = previous_envelope["document"]
    controller = _owner_visibility_controller(
        authorities=authorities,
        application_sha256=application_sha256,
        installation_path=installation,
        authority=_runtime_authority(runtime),
        origin=runtime.service.origin,
        runtime_id=runtime.service.runtime_id,
        runtime_label=runtime.service.runtime_label,
        signer_public_key=runtime.service.signer.public_key,
        clock=runtime.service.clock,
        catalog_mode="validate",
    )
    if controller.installation_digest != config_digest(previous):
        raise MessagingConfigError("messaging_visibility_presentation_conflict")
    owner = _runtime_epoch(runtime).manifest.being_ref
    if command == "visibility-propose":
        if proposal is not None or representation not in REPRESENTATIONS:
            raise MessagingConfigError("messaging_visibility_presentation_invalid")
        disclosure = copy.deepcopy(previous["disclosure"])
        disclosure["issued_at_ms"] = runtime.service.clock()
        disclosure["destination"]["representation"] = representation
        return {
            "schema": "dm.messaging.presentation-proposal/v1",
            "disclosure": disclosure,
            "bindings": [create_binding(runtime, disclosure)],
            "predecessor": {
                "disclosure": previous["disclosure"],
                "acceptance_set": previous["acceptance_set"],
            },
        }
    if (
        command not in {"visibility-accept", "visibility-apply"}
        or proposal is None
        or representation is not None
        or set(proposal) != {"schema", "disclosure", "bindings", "predecessor"}
        or proposal["schema"] != "dm.messaging.presentation-proposal/v1"
    ):
        raise MessagingConfigError("messaging_visibility_presentation_invalid")
    predecessor = proposal["predecessor"]
    if not isinstance(predecessor, dict) or set(predecessor) != {
        "disclosure",
        "acceptance_set",
    }:
        raise MessagingConfigError("messaging_visibility_presentation_invalid")
    old_disclosure = predecessor["disclosure"]
    old_acceptance = predecessor["acceptance_set"]
    current = previous["disclosure"]
    pins = (
        ("publication",)
        if "publication" in current["destination"]
        else ("bot_id", "chat_id", "topic_id")
    )
    if (
        set(old_disclosure) != set(current)
        or set(old_disclosure["destination"]) != set(current["destination"])
        or canonical_bytes({key: old_disclosure["destination"][key] for key in pins})
        != canonical_bytes({key: current["destination"][key] for key in pins})
        or old_disclosure["participants"] != current["participants"]
        or old_disclosure["schema"] != current["schema"]
        or old_disclosure["risk"] != current["risk"]
        or old_disclosure["scope"]["mode"] != current["scope"]["mode"]
        or old_disclosure["scope"]["projected_content"]
        != current["scope"]["projected_content"]
        or old_disclosure["scope_sha256"] != config_digest(old_disclosure["scope"])
        or set(old_acceptance) != {"schema", "disclosure_sha256", "bindings"}
        or old_acceptance["schema"] != "dm.messaging.visibility-acceptance-set/v1"
        or old_acceptance["disclosure_sha256"] != config_digest(old_disclosure)
        or len(old_acceptance["bindings"]) != len(current["participants"])
    ):
        raise MessagingConfigError("messaging_visibility_presentation_scope_change")
    # Each endpoint has a different directional disclosure. Existing acceptance
    # by ALL participants authenticates that exact predecessor; the peer's local
    # directional configuration is never replaced by the foreign one.
    for actor, binding in zip(
        current["participants"], old_acceptance["bindings"], strict=True
    ):
        if binding["body"]["being_ref"] != actor:
            raise MessagingConfigError("messaging_visibility_presentation_invalid")
        _verify_visibility_participant(
            authorities, actor, old_disclosure, binding, at_ms=runtime.service.clock()
        )
    disclosure = proposal["disclosure"]
    expected = copy.deepcopy(old_disclosure)
    expected["destination"]["representation"] = disclosure["destination"][
        "representation"
    ]
    expected["issued_at_ms"] = disclosure["issued_at_ms"]
    if (
        expected != disclosure
        or expected["destination"]["representation"] not in REPRESENTATIONS
        or type(disclosure["issued_at_ms"]) is not int
        or not old_disclosure["issued_at_ms"]
        <= disclosure["issued_at_ms"]
        <= runtime.service.clock()
        or not isinstance(proposal["bindings"], list)
        or not 1 <= len(proposal["bindings"]) <= len(disclosure["participants"])
    ):
        raise MessagingConfigError("messaging_visibility_presentation_scope_change")
    bindings = {}
    for binding in proposal["bindings"]:
        actor = binding["body"]["being_ref"]
        if actor not in disclosure["participants"] or actor in bindings:
            raise MessagingConfigError("messaging_visibility_presentation_invalid")
        _verify_visibility_participant(
            authorities, actor, disclosure, binding, at_ms=runtime.service.clock()
        )
        bindings[actor] = binding
    if command == "visibility-accept":
        bindings[owner] = create_binding(runtime, disclosure)
        return {**proposal, "bindings": [bindings[actor] for actor in sorted(bindings)]}
    if set(bindings) != set(disclosure["participants"]):
        raise MessagingConfigError(
            "messaging_visibility_presentation_acceptance_missing"
        )
    acceptance = {
        "schema": "dm.messaging.visibility-acceptance-set/v1",
        "disclosure_sha256": config_digest(disclosure),
        "bindings": [bindings[actor] for actor in disclosure["participants"]],
    }
    if disclosure == previous["disclosure"]:
        if acceptance != previous["acceptance_set"]:
            raise MessagingConfigError("messaging_visibility_presentation_conflict")
        return {"status": "unchanged", "installation_sha256": config_digest(previous)}
    if (
        old_disclosure != previous["disclosure"]
        or old_acceptance != previous["acceptance_set"]
    ):
        raise MessagingConfigError("messaging_visibility_presentation_conflict")
    generation = previous["generation"] + 1
    document = {
        **previous,
        "generation": generation,
        "disclosure": disclosure,
        "acceptance_set": acceptance,
        "policy": {
            **previous["policy"],
            "generation": generation,
            "representation": disclosure["destination"]["representation"],
            "acceptance_digest": config_digest(acceptance),
        },
    }
    successor = {"document": document, "binding": create_binding(runtime, document)}
    temporary = root / (".presentation-" + secrets.token_hex(16) + ".json")
    try:
        _write(root, temporary.name, canonical_bytes(successor))
        # Validate the complete candidate through the production signature,
        # qualification and policy loader BEFORE changing the selected file.
        _owner_visibility_controller(
            authorities=authorities,
            application_sha256=application_sha256,
            installation_path=temporary,
            authority=_runtime_authority(runtime),
            origin=runtime.service.origin,
            runtime_id=runtime.service.runtime_id,
            runtime_label=runtime.service.runtime_label,
            signer_public_key=runtime.service.signer.public_key,
            clock=runtime.service.clock,
            catalog_mode="validate",
        )
        if read_document(installation) != previous_envelope:
            raise MessagingConfigError("messaging_visibility_presentation_conflict")
        backup = installation.name + ".pre-presentation-" + secrets.token_hex(8)
        _write(root, backup, canonical_bytes(previous_envelope))
        _sync(root)
        os.replace(temporary, installation)
        try:
            _sync(root)
        except OSError:
            raise MessagingConfigError(
                "messaging_published_durability_uncertain"
            ) from None
    finally:
        temporary.unlink(missing_ok=True)
    return {
        "status": "presentation-selected",
        "representation": document["policy"]["representation"],
        "installation_sha256": config_digest(document),
        "generation": generation,
        "previous_installation_backup": backup,
        "audience_unchanged": True,
        "proof_key_preserved": True,
    }


def main(argv: Sequence[str] | None = None) -> int:
    """Trusted prepare/renew/revoke/recover and read-only operator entrypoints."""
    import argparse
    import signal
    import sys
    import threading
    import time

    from . import daemon
    from .messaging_config import read_document
    from .runtime import load_runtime

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command",
        choices=(
            "prepare",
            "visibility-propose",
            "visibility-accept",
            "visibility-apply",
            "replace-native-visibility",
            "select-private-sibling-visibility",
            "install-private-sibling-visibility",
            "migrate-visibility",
            "renew",
            "republish",
            "adopt-peer",
            "revoke",
            "recover",
            "diagnostics",
            "reconcile-intake",
            "run",
        ),
    )
    parser.add_argument("--state-root", type=Path, required=True)
    parser.add_argument("--bundle", default="runtime.json")
    parser.add_argument("--app-dir", type=Path)
    parser.add_argument("--password-fd", type=int, required=True)
    parser.add_argument("--visibility-installation", type=Path)
    parser.add_argument("--visibility-schema-version", type=int)
    parser.add_argument("--peer-being-ref", action="append", default=[])
    parser.add_argument("--peer-authority", type=Path)
    parser.add_argument("--peer-history", type=Path)
    parser.add_argument(
        "--spec",
        type=Path,
        help="Reviewed canonical public specification (prepare only)",
    )
    parser.add_argument(
        "--secret-dir",
        type=Path,
        help="Owner-only named transport key sources (prepare only)",
    )
    parser.add_argument("--expected-application-sha256")
    parser.add_argument("--proposal", type=Path)
    parser.add_argument("--native-visibility-configuration", type=Path)
    parser.add_argument("--expected-installation-sha256")
    parser.add_argument(
        "--representation",
        choices=("plain-json/v2", "compact-html/v1", "compact-text/v1"),
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--ready-fd", type=int)
    parser.add_argument("--intake-after", type=int, default=0)
    parser.add_argument("--intake-limit", type=int, default=32)
    parser.add_argument("--intake-max-bytes", type=int, default=8 * 1024 * 1024)
    parser.add_argument("--intake-max-elapsed-ms", type=int, default=10_000)
    args = parser.parse_args(argv)
    lock = None
    previous_signals = {}
    try:
        if args.command == "adopt-peer":
            if (
                args.peer_authority is None
                or args.peer_history is None
                or args.app_dir is not None
                or args.visibility_installation is not None
                or args.ready_fd is not None
                or args.expected_application_sha256 is not None
            ):
                raise ValueError()
        elif args.peer_authority is not None or args.peer_history is not None:
            raise ValueError()
        if args.peer_being_ref and args.command != "republish":
            raise ValueError()
        presentation_command = args.command.startswith("visibility-")
        select_private_sibling = args.command == "select-private-sibling-visibility"
        initial_private_sibling = args.command == "install-private-sibling-visibility"
        native_replacement = (
            select_private_sibling or args.command == "replace-native-visibility"
        )
        if native_replacement:
            if (
                args.app_dir is not None
                or args.visibility_installation is None
                or args.native_visibility_configuration is None
                or args.ready_fd is not None
                or re.fullmatch(
                    r"[0-9a-f]{64}", args.expected_installation_sha256 or ""
                )
                is None
            ):
                raise ValueError()
        elif initial_private_sibling:
            if (
                args.app_dir is not None
                or args.visibility_installation is None
                or args.native_visibility_configuration is None
                or args.ready_fd is not None
                or args.expected_installation_sha256 is not None
            ):
                raise ValueError()
        elif (
            args.native_visibility_configuration is not None
            or args.expected_installation_sha256 is not None
        ):
            raise ValueError()
        if (
            not presentation_command
            and not native_replacement
            and not initial_private_sibling
            and args.command != "adopt-peer"
            and args.app_dir is None
        ):
            raise ValueError()
        if presentation_command:
            if args.ready_fd is not None or args.visibility_installation is None:
                raise ValueError()
            if args.command == "visibility-propose":
                if (
                    args.representation is None
                    or args.proposal is not None
                    or args.output is None
                ):
                    raise ValueError()
            elif (
                args.proposal is None
                or args.representation is not None
                or (args.command == "visibility-accept" and args.output is None)
            ):
                raise ValueError()
        elif (
            args.proposal is not None
            or args.representation is not None
            or args.output is not None
        ):
            raise ValueError()
        if args.command == "republish":
            # A re-publication is derived from what is already published, so it
            # takes no expected digest, and it never serves traffic.
            if (
                args.ready_fd is not None
                or args.expected_application_sha256 is not None
            ):
                raise ValueError()
        elif args.command in {"renew", "revoke", "recover"}:
            if (
                args.ready_fd is not None
                or re.fullmatch(r"[0-9a-f]{64}", args.expected_application_sha256 or "")
                is None
            ):
                raise ValueError()
        elif args.expected_application_sha256 is not None:
            raise ValueError()
        if args.command == "prepare":
            # --secret-dir is required only by a specification with transport
            # routes; a v4 tribe specification has none (checked below).
            if args.spec is None or args.ready_fd is not None:
                raise ValueError()
        elif args.spec is not None or args.secret_dir is not None:
            raise ValueError()
        # A v4 tribe application sends only through its mailbox outbox and its
        # echo goes to the owner's journal: `run` serves it with closed native
        # visibility when no installation is given (checked once read below).
        if (
            args.command not in {"prepare", "republish", "adopt-peer", "run"}
            and args.visibility_installation is None
        ):
            raise ValueError()
        if args.command == "migrate-visibility":
            if (
                args.visibility_schema_version != VISIBILITY_SCHEMA_VERSION
                or args.ready_fd is not None
            ):
                raise ValueError()
        elif args.visibility_schema_version is not None:
            raise ValueError()
        root = daemon._state_root(args.state_root)
        lock = daemon.acquire_lock(root)

        def clock() -> int:
            return time.time_ns() // 1000000

        if native_replacement or (presentation_command and args.app_dir is None):
            visibility = None
            visibility_factory = daemon._visibility_factory(
                args.visibility_installation, clock=clock
            )
        elif (
            initial_private_sibling
            or presentation_command
            or args.command
            in {
                "prepare",
                "republish",
                "adopt-peer",
            }
        ):
            # Signing an app presentation must not authenticate the base native
            # catalogs with that app's different proof key. The closed bootstrap
            # cannot send and leaves catalogs intact; visibility_presentation
            # authenticates the selected installation and complete successor.
            # Re-publication also repairs the document its factory would reject.
            visibility = closed_visibility(clock=clock, catalog_mode="migrate")
            visibility_factory = None
        elif args.command == "run" and args.visibility_installation is None:
            selected_application, _selected_metadata = _read_publication(
                _directory(args.app_dir), lambda _document, _binding: None
            )
            if selected_application["schema"] != APPLICATION_SCHEMA_V4:
                raise ValueError()
            visibility = closed_visibility(clock=clock, catalog_mode="migrate")
            visibility_factory = None
        else:
            assert args.visibility_installation is not None
            selected_application, _selected_metadata = _read_publication(
                _directory(args.app_dir), lambda _document, _binding: None
            )
            visibility = None
            visibility_factory = _visibility_factory(
                selected_application,
                args.visibility_installation,
                clock=clock,
                catalog_mode=(
                    "migrate" if args.command == "migrate-visibility" else "validate"
                ),
            )
        runtime = load_runtime(
            root,
            args.bundle,
            daemon._password_reader(args.password_fd),
            clock=clock,
            egress=visibility,
            egress_factory=visibility_factory,
        )
        if args.command == "prepare":
            assert args.spec is not None
            spec = read_document(args.spec)
            validate_shape(spec, specification=True)
            routes = application_routes(spec)
            if routes and args.secret_dir is None:
                raise ValueError()
            source_root = (
                None if args.secret_dir is None else _directory(args.secret_dir)
            )
            sources = {
                route["secret_file"]: source_root / route["secret_file"]
                for route in routes
                if source_root is not None
            }
            result = prepare(runtime, args.app_dir, spec, secret_sources=sources)
        elif args.command == "adopt-peer":
            assert args.peer_authority is not None and args.peer_history is not None
            result = adopt_peer_authority(
                runtime,
                read_document(args.peer_authority),
                read_document(args.peer_history),
                bundle_name=args.bundle,
            )
        elif initial_private_sibling:
            assert args.visibility_installation is not None
            assert args.native_visibility_configuration is not None
            result = install_private_sibling_visibility(
                runtime,
                args.visibility_installation,
                read_document(args.native_visibility_configuration),
                bundle_name=args.bundle,
            )
        elif native_replacement:
            assert args.visibility_installation is not None
            assert args.native_visibility_configuration is not None
            assert args.expected_installation_sha256 is not None
            result = replace_native_visibility_destination(
                runtime,
                args.visibility_installation,
                read_document(args.native_visibility_configuration),
                expected_installation_sha256=args.expected_installation_sha256,
                bundle_name=args.bundle,
                select_private_sibling=select_private_sibling,
            )
        elif presentation_command:
            assert args.visibility_installation is not None
            proposal = (
                read_document(args.proposal) if args.proposal is not None else None
            )
            result = visibility_presentation(
                runtime,
                args.app_dir,
                args.visibility_installation,
                command=args.command,
                representation=args.representation,
                proposal=proposal,
                bundle_name=args.bundle,
            )
            if args.command != "visibility-apply":
                assert args.output is not None
                _write(
                    _directory(args.output.parent),
                    args.output.name,
                    canonical_bytes(result),
                )
                result = {
                    "status": "presentation-proposal-signed",
                    "proposal_sha256": config_digest(result),
                }
        elif args.command == "migrate-visibility":
            application, _metadata = read_publication(runtime, _directory(args.app_dir))
            runtime = load_application(runtime, args.app_dir)
            runtime.egress.migrate_registered_catalogs(
                version=VISIBILITY_SCHEMA_VERSION
            )
            runtime.egress.validate_registered_catalogs()
            result = {
                "status": "visibility-migrated",
                "visibility_schema_version": VISIBILITY_SCHEMA_VERSION,
                "application_sha256": config_digest(application),
                "catalog_count": len(runtime.egress.registered_catalog_ids()),
            }
        elif args.command == "republish":
            result = republish(
                runtime,
                args.app_dir,
                installation=args.visibility_installation,
                bundle_name=args.bundle,
                peer_being_refs=args.peer_being_ref,
            )
        elif args.command in {"renew", "revoke", "recover"}:
            operation = {
                "renew": renew,
                "revoke": revoke_capability,
                "recover": recover,
            }[args.command]
            result = operation(
                runtime,
                args.app_dir,
                expected_application_sha256=args.expected_application_sha256,
            )
        else:
            application, metadata = read_publication(runtime, _directory(args.app_dir))
            if (
                args.visibility_installation is None
                and application["schema"] != APPLICATION_SCHEMA_V4
            ):
                raise ValueError()
            runtime = load_application(runtime, args.app_dir)
            if args.command == "run":
                stop = threading.Event()

                def request_stop(_number: int, _frame: FrameType | None) -> None:
                    stop.set()

                for number in (signal.SIGTERM, signal.SIGINT):
                    previous_signals[number] = signal.signal(number, request_stop)
                daemon.serve_forever(runtime, stop=stop, ready_descriptor=args.ready_fd)
                return 0
            assert runtime.service.messaging is not None
            if args.command == "reconcile-intake":
                from .mailbox import tribe_group
                from .messaging import GroupMessaging

                groups = [
                    tribe_group(channel)
                    for channel in runtime.service.messaging.channels.values()
                    if isinstance(tribe_group(channel), GroupMessaging)
                ]
                if len(groups) != 1:
                    raise ValueError("tribe_intake_owner_required")
                result = groups[0].reconcile_intake(
                    after=args.intake_after,
                    limit=args.intake_limit,
                    max_bytes=args.intake_max_bytes,
                    max_elapsed_ms=args.intake_max_elapsed_ms,
                )
                print(json.dumps(result, sort_keys=True))
                return 0
            result = {
                "status": "ready",
                "application_sha256": config_digest(application),
                "client_config": str(metadata / "client.json"),
                "client_key": str(args.app_dir / "client.key"),
                "runtime_id": runtime.service.runtime_id,
                "application_schema": APPLICATION_SCHEMA,
                "incoming_channels": sorted(runtime.service.messaging.channels),
                "outgoing_channels": sorted(runtime.service.messaging.deliveries),
                "mirror_enabled": False,
            }
        print(json.dumps(result, sort_keys=True))
        return 0
    except MessagingConfigError as error:
        print(str(error), file=sys.stderr)
        return 1
    except Exception:
        print("messaging_operator_refused", file=sys.stderr)
        return 1
    finally:
        for number, handler in previous_signals.items():
            signal.signal(number, handler)
        if lock is not None:
            os.close(lock)


if __name__ == "__main__":
    raise SystemExit(main())
