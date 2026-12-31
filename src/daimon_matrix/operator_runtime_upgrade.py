"""Trusted owner-local offline upgrades; never a model-facing tool.

Legacy conversion executes only the pinned 915c56c source artifact as a validator.
Current V7/V8 profile upgrades use this installed release's native validator.
The owner must stop AND fence all consumers (including auto-restarts) before
using this module. Advisory daemon locks are not host lifecycle fencing.
Staging never changes the source. Failed stages are retained, not auto-repaired.
"""

from __future__ import annotations

import copy
import fcntl
import hashlib
import json
import os
import stat
import subprocess
import sys
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from . import operator_capabilities as profiles
from .authority_delivery import (
    PENDING_FILENAME,
    AuthorityChainError,
    discard_pending,
    pending_status,
    read_bundle,
    read_pending,
    verify_chain,
)
from .canonical import canonical_bytes
from .identity import signing_descriptor
from .keystore import EncryptedKeystore
from .local_api import create_capability
from .service import OPERATOR_CAPABILITY_PROFILES

LEGACY_REVISION = "915c56c8899fd53d683bd7c7c81c3465b600bed9"
# SHA256 of sorted compact JSON {relative src filename: SHA256(file bytes)}.
# All 48 files, not just runtime.py; no ambient/dynamic legacy imports.
LEGACY_SOURCE_SHA256 = (
    "f3f219144f58a46431304802ea8f887bc9e9376fc745bc60a9f28f13457de764"
)
LOCK = ".daimon-matrixd.lock"
MAX_FILE = 512 * 1024 * 1024
MAX_LEDGER = 4 * 1024 * 1024 * 1024
LEDGER_CHUNK = 1024 * 1024
CONTROLLER_LIFETIME = "owner-profile-horizon/v1"
# A profile becomes renewable in the last quarter of its own validity, at most
# seven days before expiry. Renewal still re-validates the signed runtime and
# existing custody; the window only selects which active rows are reissued.
PROFILE_RENEWAL_WINDOW_MS = 7 * 24 * 60 * 60 * 1000
AUTOMATIC_RENEWAL_PREFIX = ".profile-renewal-"
AUTHORITY_UPDATE_PREFIX = ".authority-update-"
AUTOMATIC_RENEWAL_REQUEST_MS = 15 * 60 * 1000
AUTOMATIC_RENEWAL_MARGIN_MS = 60 * 1000


class UpgradeError(ValueError):
    """Bounded refusal; never includes custody or subprocess diagnostics."""


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _path(path: Path, *, private: bool = True) -> Path:
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise UpgradeError("upgrade_absolute_path_required")
    for item in (*reversed(path.parents), path):
        info = item.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()}:
            raise UpgradeError("upgrade_unsafe_path")
        if (
            private
            and stat.S_IMODE(info.st_mode) & 0o022
            and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)
        ):
            raise UpgradeError("upgrade_unsafe_ancestor")
    info = path.stat()
    if private and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077):
        raise UpgradeError("upgrade_private_directory_required")
    return path


@dataclass(frozen=True)
class _StreamedLedger:
    source: Path = field(compare=False)
    size: int
    sha256: str


_Snapshot = dict[str, bytes | _StreamedLedger]


def _metadata(data: bytes | _StreamedLedger) -> bytes:
    if not isinstance(data, bytes):
        raise UpgradeError("upgrade_metadata_expected")
    return data


def _ledger_digest(fd: int, size: int, target: BinaryIO | None = None) -> str:
    if not 0 <= size <= MAX_LEDGER:
        raise UpgradeError("upgrade_file_too_large")
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        data = os.read(fd, min(remaining, LEDGER_CHUNK))
        if not data:
            raise UpgradeError("upgrade_streamed_ledger_changed")
        digest.update(data)
        if target is not None:
            target.write(data)
        remaining -= len(data)
    if os.read(fd, 1):
        raise UpgradeError("upgrade_streamed_ledger_changed")
    return digest.hexdigest()


def _snapshot(root: Path, *, private: bool = True) -> _Snapshot:
    _path(root, private=private)
    result: _Snapshot = {}

    def walk(fd: int, prefix: str) -> None:
        for name in sorted(os.listdir(fd)):
            child = os.open(
                name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd
            )
            try:
                info = os.fstat(child)
                if info.st_uid not in (
                    {os.geteuid()} if private else {0, os.geteuid()}
                ):
                    raise UpgradeError("upgrade_wrong_owner")
                if private and stat.S_IMODE(info.st_mode) & 0o077:
                    raise UpgradeError("upgrade_unsafe_mode")
                key = prefix + name
                if stat.S_ISDIR(info.st_mode):
                    if private:
                        result[key + "/"] = b""
                    walk(child, key + "/")
                elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                    if name.endswith(("-wal", "-shm", "-journal")):
                        raise UpgradeError("upgrade_sqlite_sidecar_requires_quiescence")
                    if private and name == "ledger.sqlite" and info.st_size > MAX_FILE:
                        result[key] = _StreamedLedger(
                            root / key,
                            info.st_size,
                            _ledger_digest(child, info.st_size),
                        )
                    else:
                        with os.fdopen(os.dup(child), "rb") as stream:
                            data = stream.read(MAX_FILE + 1)
                        if len(data) > MAX_FILE:
                            raise UpgradeError("upgrade_file_too_large")
                        result[key] = data
                else:
                    raise UpgradeError("upgrade_special_or_linked_file")
            finally:
                os.close(child)

    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        walk(fd, "")
    finally:
        os.close(fd)
    return result


def _inventory(snapshot: _Snapshot) -> str:
    return _digest(
        {
            name: data.sha256
            if isinstance(data, _StreamedLedger)
            else hashlib.sha256(data).hexdigest()
            for name, data in snapshot.items()
        }
    )


def inventory_digest(root: Path) -> str:
    """Read-only exact regular-file inventory; refuses unsafe custody metadata."""
    return _inventory(_snapshot(root))


def _sync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_file(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _write(path: Path, data: bytes) -> None:
    _write_file(path, data)
    _sync(path.parent)


def _write_whole(path: Path, data: bytes) -> None:
    """Write a receipt whose name alone means that it is complete."""
    temporary = path.with_name("." + path.stem + "-" + os.urandom(16).hex())
    _write(temporary, data)
    os.rename(temporary, path)
    _sync(path.parent)


def _copy_ledger(ledger: _StreamedLedger, path: Path) -> None:
    _path(ledger.source.parent)
    fd = os.open(ledger.source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077
            or info.st_size != ledger.size
        ):
            raise UpgradeError("upgrade_streamed_ledger_changed")
        out = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(out, "wb") as stream:
            if _ledger_digest(fd, ledger.size, stream) != ledger.sha256:
                raise UpgradeError("upgrade_streamed_ledger_changed")
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)


def _copy(snapshot: _Snapshot, root: Path) -> None:
    """Persist a private tree before returning, without per-file directory flushes.

    No caller publishes an incomplete tree. Each file is durable before the
    final bottom-up directory sync makes its name durable; partial trees remain
    owned recovery state if writing or syncing fails.
    """
    root.mkdir(mode=0o700)
    directories = {root}
    for name, data in snapshot.items():
        path = root / name
        missing = []
        parent = path.parent
        while not parent.exists():
            missing.append(parent)
            parent = parent.parent
        for directory in reversed(missing):
            directory.mkdir(mode=0o700)
            directories.add(directory)
        if name.endswith("/"):
            path.mkdir(mode=0o700, exist_ok=True)
            directories.add(path)
        elif isinstance(data, _StreamedLedger):
            _copy_ledger(data, path)
        else:
            _write_file(path, data)
    for directory in sorted(
        directories, key=lambda item: len(item.parts), reverse=True
    ):
        _sync(directory)
    _sync(root.parent)


def _copy_capability_trees(snapshot: _Snapshot, transaction: Path) -> Path:
    """Copy the same immutable snapshot with two finite, joined I/O workers."""
    candidate = transaction / "successor"
    with ThreadPoolExecutor(
        max_workers=2, thread_name_prefix="dm-upgrade-copy"
    ) as pool:
        futures = [
            pool.submit(_copy, snapshot, destination)
            for destination in (transaction / "checkpoint", candidate)
        ]
        for future in futures:
            future.result()
    return candidate


@contextmanager
def _locks(source: Path) -> Iterator[None]:
    # Require the pre-existing daemon lock: even lock creation would change the
    # exact source. Provision it while fencing consumers BEFORE inventory review.
    _path(source)
    _path(source.parent)
    parent = os.open(source.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    lock = -1
    try:
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        lock = os.open(source / LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(lock)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077
        ):
            raise UpgradeError("upgrade_unsafe_runtime_lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        if lock >= 0:
            os.close(lock)
        os.close(parent)


def _validate(root: Path, code: Path, password: bytes) -> None:
    script = """
import os,shutil,sys,tempfile,time
sys.path.insert(0,sys.argv[1])
from pathlib import Path
from daimon_matrix.runtime import load_runtime
password=os.read(int(sys.argv[3]),4097)
clock=lambda:time.time_ns()//1000000
options={}
try:
    from daimon_matrix.native_egress import closed_visibility
except ModuleNotFoundError as exc:
    if exc.name != 'daimon_matrix.native_egress':
        raise
else:
    options['egress']=closed_visibility(clock=clock,catalog_mode='migrate')
runtime_root=Path(sys.argv[2])
with tempfile.TemporaryDirectory(
    prefix='.dm-runtime-validate-', dir=runtime_root.parent
) as scratch:
    clone=Path(scratch)/'runtime'
    shutil.copytree(runtime_root,clone)
    load_runtime(
        clone,
        'runtime.json',
        lambda:bytearray(password),
        clock=clock,
        **options,
    )
"""
    read, write = os.pipe()
    try:
        os.write(write, password)
        os.close(write)
        write = -1
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", script, str(code), str(root), str(read)],
            pass_fds=(read,),
            env={},
            capture_output=True,
            timeout=120,
        )
        if result.returncode:
            raise UpgradeError("upgrade_runtime_validation_rejected")
    finally:
        os.close(read)
        if write >= 0:
            os.close(write)


def _forward_authorization(
    bundle: dict[str, Any],
    expires_at_ms: int,
    *,
    renew_receiving_controller: bool = False,
    renew_expired_profiles: bool = False,
) -> int:
    """Require current owner grants; never treat a revoked role as renewable."""
    now = time.time_ns() // 1000000
    for row in bundle["capabilities"]:
        descriptor = row["descriptor"]
        if descriptor["status"] != "active":
            raise UpgradeError("upgrade_legacy_authorization_inactive")
        if now < descriptor["not_before_ms"]:
            raise UpgradeError("upgrade_legacy_authorization_not_yet_valid")
        if now >= descriptor["not_after_ms"] and not (
            bundle["schema"] == "dm.runtime.bundle/v8"
            and (
                renew_expired_profiles
                or (
                    renew_receiving_controller
                    and row["profile"]
                    == profiles.host_capability_profile("receiving-controller")
                )
            )
        ):
            raise UpgradeError("upgrade_legacy_authorization_expired")
    if now >= expires_at_ms:
        raise UpgradeError("upgrade_authorization_expired")
    return now


def _controller_grant_expiry(bundle: dict[str, Any], issued_at_ms: int) -> int:
    """Bound this local role by existing owner grants, not the update deadline."""
    profile = profiles.host_capability_profile("receiving-controller")
    horizons = [issued_at_ms + profiles.OPERATOR_CAPABILITY_TTL_MS]
    for row in bundle["capabilities"]:
        if row["profile"] == profile:
            continue
        expiry = row["descriptor"]["not_after_ms"]
        if type(expiry) is not int:
            raise UpgradeError("upgrade_controller_authorization_horizon")
        horizons.append(expiry)
    return min(horizons)


def stage(
    *,
    source: Path,
    transaction: Path,
    legacy_source: Path,
    legacy_sha256: str,
    expected_source_sha256: str,
    expected_counter: int,
    expected_control_head: str,
    expected_being_ref: str,
    expected_origin: dict[str, Any],
    password: bytes,
    expires_at_ms: int,
    externally_quiesced: bool,
) -> dict[str, Any]:
    """Prepare a durable unpublished successor and untouched rollback evidence.

    Explicit pins are owner-reviewed inputs, not authorization obtained from a
    model or from the source bundle itself. No service or external client changes.
    """
    if not externally_quiesced or not 1 <= len(password) <= 4096:
        raise UpgradeError("upgrade_quiescence_and_password_required")
    if transaction.parent != source.parent or transaction == source:
        raise UpgradeError("upgrade_sibling_transaction_required")
    now = time.time_ns() // 1000000
    if not now < expires_at_ms <= now + profiles.OPERATOR_CAPABILITY_TTL_MS:
        raise UpgradeError("upgrade_invalid_expiry")
    code = _snapshot(legacy_source, private=False)
    if (
        legacy_sha256 != LEGACY_SOURCE_SHA256
        or _inventory(code) != LEGACY_SOURCE_SHA256
    ):
        raise UpgradeError("upgrade_legacy_artifact_mismatch")
    with _locks(source):
        snapshot = _snapshot(source)
        if _inventory(snapshot) != expected_source_sha256:
            raise UpgradeError("upgrade_source_conflict")
        bundle = json.loads(_metadata(snapshot["runtime.json"]))
        signing_slot = bundle["keystore"]["signing_slot"]
        label = signing_slot.removeprefix("runtime.signing.v1:")
        if (
            bundle.get("schema") != "dm.runtime.bundle/v7"
            or bundle["keystore"]["filename"] != "custody.json"
            or signing_slot != f"runtime.signing.v1:{label}"
            or len(bundle["capabilities"]) not in (1, 2)
            or len({row["secret_slot"] for row in bundle["capabilities"]})
            != len(bundle["capabilities"])
            or f"runtime.capability.v1:{label}"
            not in {row["secret_slot"] for row in bundle["capabilities"]}
            # The independently named observer must be the other distinct row,
            # even when the signing label itself begins with "status:".
            or (
                len(bundle["capabilities"]) == 2
                and not any(
                    isinstance(row["secret_slot"], str)
                    and row["secret_slot"] != f"runtime.capability.v1:{label}"
                    and row["secret_slot"].startswith("runtime.capability.v1:status:")
                    and row["secret_slot"] != "runtime.capability.v1:status:"
                    and row["descriptor"]["methods"]
                    == sorted(profiles.HOST_CAPABILITY_PROFILES["status"])
                    for row in bundle["capabilities"]
                )
            )
            or {"runtime_id", "runtime_label", "operator_capability_binding"}
            & bundle.keys()
        ):
            raise UpgradeError("upgrade_unsupported_legacy_shape")
        if (
            bundle["keystore"]["counter"] != expected_counter
            or bundle["control_head"] != expected_control_head
            or bundle["manifest"]["being_ref"] != expected_being_ref
            or bundle["local_origin"] != expected_origin
        ):
            raise UpgradeError("upgrade_identity_or_revision_conflict")
        _forward_authorization(bundle, expires_at_ms)
        if len(bundle["capabilities"]) == 1:
            # An original enrollment need not have a host observer. Validate
            # the complete pinned legacy contract before creating a transaction:
            # dropping a row from a two-capability bundle without retiring its
            # custody slot must still fail, without leaving staged artifacts.
            _validate(source, legacy_source, password)
        transaction.mkdir(mode=0o700)
        _sync(transaction.parent)
        _copy(snapshot, transaction / "checkpoint")
        _copy(code, transaction / "legacy-code")
        _copy(snapshot, transaction / "validation")
        _validate(transaction / "validation", transaction / "legacy-code", password)
        if inventory_digest(transaction / "validation") != expected_source_sha256:
            raise UpgradeError("upgrade_legacy_validation_changed_copy")
        _forward_authorization(bundle, expires_at_ms)
        candidate = transaction / "successor"
        _copy(snapshot, candidate)
        store = EncryptedKeystore(candidate / "custody.json")
        current = store.open(
            lambda: bytearray(password),
            minimum_counter=expected_counter,
            required_control_head=expected_control_head,
        )
        if current.counter != expected_counter:
            raise UpgradeError("upgrade_custody_revision_conflict")
        slot = bundle["keystore"]["signing_slot"]
        label = slot.removeprefix("runtime.signing.v1:")
        seed = current.secrets[slot]
        rid = profiles.operator_runtime_id(
            label,
            expected_being_ref,
            expected_origin,
            signing_descriptor(seed)["key_id"],
        )
        retired = {row["secret_slot"] for row in bundle["capabilities"]}
        secrets = {
            key: value for key, value in current.secrets.items() if key not in retired
        }
        now = _forward_authorization(bundle, expires_at_ms)
        rows = []
        for names, methods, profile_fn, slot_fn, prefix in (
            (
                profiles.OPERATOR_PROFILE_NAMES,
                OPERATOR_CAPABILITY_PROFILES,
                profiles.operator_capability_profile,
                profiles.operator_capability_slot,
                "operator",
            ),
            (
                profiles.HOST_PROFILE_NAMES,
                profiles.HOST_CAPABILITY_PROFILES,
                profiles.host_capability_profile,
                profiles.host_capability_slot,
                "host",
            ),
        ):
            for name in names:
                capability = create_capability(
                    os.urandom(32),
                    client_id=f"client:{prefix}:{label}:{name}",
                    methods=sorted(methods[name]),
                    not_before_ms=now,
                    not_after_ms=expires_at_ms,
                )
                profile = profile_fn(name)
                secret_slot = slot_fn(label, name)
                secrets[secret_slot] = capability.key
                rows.append(
                    dict(
                        descriptor=capability.descriptor,
                        profile=profile,
                        runtime_id=rid,
                        secret_slot=secret_slot,
                    )
                )
                directory = candidate / profile["client_directory"]
                if directory.parent != candidate and directory != candidate:
                    directory.parent.mkdir(mode=0o700, exist_ok=True)
                directory.mkdir(mode=0o700, exist_ok=True)
                for filename, data in (
                    (
                        profile["client_config_filename"],
                        canonical_bytes(
                            dict(
                                schema="dm.local.client-config/v3",
                                capability=capability.descriptor,
                                expected_server=expected_origin,
                                runtime_id=rid,
                                runtime_label=label,
                            )
                        ),
                    ),
                    (profile["client_key_filename"], capability.key),
                ):
                    path = directory / filename
                    path.unlink(missing_ok=True)  # unpublished private copy only
                    _write(path, data)
        _forward_authorization(bundle, expires_at_ms)
        updated = store.rotate(
            lambda: bytearray(password),
            lambda: bytearray(password),
            expected_counter=current.counter,
            control_head=current.control_head,
            secrets=secrets,
        )
        bundle.update(
            runtime_id=rid,
            runtime_label=label,
            capabilities=rows,
            operator_capability_binding=profiles.create_operator_capability_binding(
                runtime_id=rid,
                runtime_label=label,
                being_ref=expected_being_ref,
                origin=expected_origin,
                signing_seed=seed,
                capability_rows=rows,
            ),
        )
        bundle["keystore"]["counter"] = updated.counter
        (candidate / "runtime.json").unlink()
        _write(candidate / "runtime.json", canonical_bytes(bundle))
        _validate(candidate, Path(__file__).resolve().parent.parent, password)
        after = _snapshot(candidate)
        replaced = {
            "runtime.json",
            "custody.json",
            ".custody.json.highwater",
            "client.json",
            "client.key",
        }
        for name, original in snapshot.items():
            if name not in replaced and after.get(name) != original:
                raise UpgradeError("upgrade_history_changed")
        # Persist the generated directory entries as well as each private file.
        for name in reversed(sorted(after)):
            if name.endswith("/"):
                _sync(candidate / name)
        _sync(candidate)
        _sync(transaction)
        if inventory_digest(source) != expected_source_sha256:
            raise UpgradeError("upgrade_source_conflict")
        receipt = dict(
            schema="dm.operator.runtime-upgrade/v1",
            source=str(source),
            transaction=str(transaction),
            legacy_revision=LEGACY_REVISION,
            legacy_sha256=legacy_sha256,
            source_sha256=expected_source_sha256,
            successor_sha256=_inventory(after),
            counter_before=expected_counter,
            counter_after=updated.counter,
            control_head=expected_control_head,
            being_ref=expected_being_ref,
            origin=expected_origin,
            runtime_id=rid,
            expires_at_ms=expires_at_ms,
        )
        # The bundle above now contains successor rows; admit against the exact
        # original legacy descriptors, not the newly issued authority.
        _forward_authorization(
            json.loads(_metadata(snapshot["runtime.json"])), expires_at_ms
        )
        _write(transaction / "ready.json", canonical_bytes(receipt))
        return receipt


def _exchange(source: Path, successor: Path) -> None:
    """One Linux renameat2(RENAME_EXCHANGE), never a two-rename emulation."""
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    if rename is None:
        raise UpgradeError("upgrade_atomic_exchange_unavailable")
    rename.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    rename.restype = ctypes.c_int
    left = os.open(source.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    right = os.open(successor.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if rename(
            left, os.fsencode(source.name), right, os.fsencode(successor.name), 2
        ):
            raise UpgradeError("upgrade_atomic_exchange_failed")
        os.fsync(left)
        os.fsync(right)
    finally:
        os.close(right)
        os.close(left)


def _additions(value: Any) -> dict[str, list[str]]:
    if not isinstance(value, dict) or not value:
        raise UpgradeError("upgrade_invalid_method_additions")
    for role, methods in value.items():
        if (
            role not in OPERATOR_CAPABILITY_PROFILES
            or not isinstance(methods, list)
            or not methods
            or any(not isinstance(method, str) for method in methods)
            or methods != sorted(set(methods))
            or not set(methods) <= OPERATOR_CAPABILITY_PROFILES[role]
        ):
            raise UpgradeError("upgrade_method_outside_profile")
    return value


def profile_renewal_window_ms(descriptor: dict[str, Any]) -> int:
    """Renewal lead for one descriptor: min(7 days, 25% of its lifetime)."""
    lifetime = descriptor["not_after_ms"] - descriptor["not_before_ms"]
    if type(lifetime) is not int:
        raise UpgradeError("upgrade_invalid_profile_renewal")
    return min(PROFILE_RENEWAL_WINDOW_MS, max(0, lifetime) // 4)


def profile_renewal_due(descriptor: dict[str, Any], now_ms: int) -> bool:
    """Expired rows and rows inside their renewal window are renewable."""
    remaining: int = descriptor["not_after_ms"] - now_ms
    return remaining <= profile_renewal_window_ms(descriptor)


def _renewed_profile_expiry(
    bundle: dict[str, Any], profile: dict[str, Any], renewal: dict[str, int]
) -> int:
    """An optional controller never outlives the resulting original roles."""
    expiry = renewal["not_after_ms"]
    if profile != profiles.host_capability_profile("receiving-controller"):
        return expiry
    horizons: list[int] = [expiry]
    horizons.extend(
        row["descriptor"]["not_after_ms"]
        for row in bundle["capabilities"]
        if row["profile"] != profile
        and not profile_renewal_due(row["descriptor"], renewal["issued_at_ms"])
    )
    return min(horizons)


KEYSTORE_LOCK = ".custody.json.lock"


def _created_keystore_lock(before: _Snapshot, after: _Snapshot) -> set[str]:
    """The keystore's own empty lock file, first created by this custody write.

    ``EncryptedKeystore`` serializes writers with ``.custody.json.lock``. A tree
    that never wrote custody since its installation has none, so the successor
    of its first renewal or capability upgrade gains it. Only that exact empty
    regular file is tolerated; any content, or any other new file, still fails
    the strict successor comparison.
    """
    if KEYSTORE_LOCK in before or KEYSTORE_LOCK not in after:
        return set()
    if after[KEYSTORE_LOCK] != b"":
        raise UpgradeError("upgrade_history_or_unrelated_files_changed")
    return {KEYSTORE_LOCK}


def _profile_renewal_successor(
    before: _Snapshot, after: _Snapshot, renewal: Any
) -> None:
    """Permit only renewable-role lifetimes and one monotonic custody advance."""
    if not isinstance(renewal, dict) or set(renewal) != {
        "issued_at_ms",
        "not_after_ms",
    }:
        raise UpgradeError("upgrade_invalid_profile_renewal")
    issued, expiry = renewal["issued_at_ms"], renewal["not_after_ms"]
    if (
        type(issued) is not int
        or type(expiry) is not int
        or not 0 <= issued < expiry <= issued + profiles.OPERATOR_CAPABILITY_TTL_MS
    ):
        raise UpgradeError("upgrade_invalid_profile_renewal")
    old, new = (
        json.loads(_metadata(before["runtime.json"])),
        json.loads(_metadata(after["runtime.json"])),
    )
    changed = {"capabilities", "operator_capability_binding", "keystore"}
    if (
        old["schema"] != "dm.runtime.bundle/v8"
        or set(old) != set(new)
        or any(old[k] != new[k] for k in old if k not in changed)
        or new["keystore"]
        != {**old["keystore"], "counter": old["keystore"]["counter"] + 1}
        or len(old["capabilities"]) != len(new["capabilities"])
    ):
        raise UpgradeError("upgrade_identity_or_history_changed")
    allowed = {"runtime.json", "custody.json", ".custody.json.highwater"}
    renewed = 0
    for row, successor in zip(old["capabilities"], new["capabilities"], strict=True):
        descriptor = row["descriptor"]
        if descriptor["status"] != "active" or issued < descriptor["not_before_ms"]:
            raise UpgradeError("upgrade_legacy_authorization_inactive")
        if not profile_renewal_due(descriptor, issued):
            if row != successor:
                raise UpgradeError("upgrade_unrelated_profile_changed")
            continue
        updated = successor["descriptor"]
        changing = {"not_before_ms", "not_after_ms", "capability_id"}
        if (
            {k: v for k, v in row.items() if k != "descriptor"}
            != {k: v for k, v in successor.items() if k != "descriptor"}
            or {k: v for k, v in descriptor.items() if k not in changing}
            != {k: v for k, v in updated.items() if k not in changing}
            or updated["not_before_ms"] != issued
            or updated["not_after_ms"]
            != _renewed_profile_expiry(old, row["profile"], renewal)
        ):
            raise UpgradeError("upgrade_profile_renewal_conflict")
        filename = str(
            Path(row["profile"]["client_directory"])
            / row["profile"]["client_config_filename"]
        )
        expected = json.loads(_metadata(before[filename]))
        expected["capability"] = updated
        if json.loads(_metadata(after[filename])) != expected:
            raise UpgradeError("upgrade_client_binding_changed")
        allowed.add(filename)
        renewed += 1
    if (
        not renewed
        or set(before) | _created_keystore_lock(before, after) != set(after)
        or any(before[name] != after[name] for name in before if name not in allowed)
    ):
        raise UpgradeError("upgrade_history_or_unrelated_files_changed")


def _capability_successor(
    before: _Snapshot,
    after: _Snapshot,
    additions: Any,
    *,
    provision_receiving_controller: bool = False,
    renew_receiving_controller: bool = False,
    receiving_controller_lifetime: str | None = None,
    profile_renewal: dict[str, int] | None = None,
) -> None:
    """Allow exactly the requested profile additions and custody counter advance."""
    if profile_renewal is not None:
        if (
            additions != {}
            or provision_receiving_controller
            or renew_receiving_controller
            or receiving_controller_lifetime is not None
        ):
            raise UpgradeError("upgrade_invalid_profile_renewal")
        _profile_renewal_successor(before, after, profile_renewal)
        return
    if (
        type(provision_receiving_controller) is not bool
        or type(renew_receiving_controller) is not bool
        or (provision_receiving_controller and renew_receiving_controller)
        or (renew_receiving_controller and additions != {})
        or receiving_controller_lifetime not in {None, CONTROLLER_LIFETIME}
        or (
            renew_receiving_controller
            and receiving_controller_lifetime != CONTROLLER_LIFETIME
        )
        or (
            receiving_controller_lifetime is not None
            and not (provision_receiving_controller or renew_receiving_controller)
        )
    ):
        raise UpgradeError("upgrade_invalid_controller_selection")
    additions = (
        {}
        if additions == {}
        and (provision_receiving_controller or renew_receiving_controller)
        else _additions(additions)
    )
    old = json.loads(_metadata(before["runtime.json"]))
    new = json.loads(_metadata(after["runtime.json"]))
    changed = {"capabilities", "operator_capability_binding", "keystore"}
    if set(old) != set(new) or any(
        old[key] != new[key] for key in old if key not in changed
    ):
        raise UpgradeError("upgrade_identity_or_history_changed")
    expected_keystore = {**old["keystore"], "counter": old["keystore"]["counter"] + 1}
    if new["keystore"] != expected_keystore:
        raise UpgradeError("upgrade_custody_revision_conflict")
    if len(new["capabilities"]) != len(old["capabilities"]) + int(
        provision_receiving_controller
    ):
        raise UpgradeError("upgrade_unrelated_profile_changed")
    allowed_files = {"runtime.json", "custody.json", ".custody.json.highwater"}
    found = set()
    renewed = False
    for original, successor in zip(
        old["capabilities"],
        new["capabilities"][: len(old["capabilities"])],
        strict=True,
    ):
        role = original["profile"]["role"]
        if renew_receiving_controller and original[
            "profile"
        ] == profiles.host_capability_profile("receiving-controller"):
            descriptor, updated = original["descriptor"], successor["descriptor"]
            changing = {"not_before_ms", "not_after_ms", "capability_id"}
            if (
                renewed
                or old["schema"] != "dm.runtime.bundle/v8"
                or descriptor["status"] != "active"
                or {k: v for k, v in original.items() if k != "descriptor"}
                != {k: v for k, v in successor.items() if k != "descriptor"}
                or {k: v for k, v in descriptor.items() if k not in changing}
                != {k: v for k, v in updated.items() if k not in changing}
                or not descriptor["not_after_ms"]
                <= updated["not_before_ms"]
                < updated["not_after_ms"]
                or updated["not_after_ms"]
                != _controller_grant_expiry(old, updated["not_before_ms"])
            ):
                raise UpgradeError("upgrade_controller_renewal_conflict")
            filename = str(
                Path(original["profile"]["client_directory"])
                / original["profile"]["client_config_filename"]
            )
            allowed_files.add(filename)
            expected_config = json.loads(_metadata(before[filename]))
            expected_config["capability"] = updated
            if json.loads(_metadata(after[filename])) != expected_config:
                raise UpgradeError("upgrade_client_binding_changed")
            renewed = True
            continue
        if original["profile"]["schema"] != profiles.OPERATOR_CAPABILITY_PROFILE_SCHEMA:
            if original != successor:
                raise UpgradeError("upgrade_unrelated_profile_changed")
            continue
        if role not in additions:
            if original != successor:
                raise UpgradeError("upgrade_unrelated_profile_changed")
            continue
        found.add(role)
        descriptor = original["descriptor"]
        updated = successor["descriptor"]
        expected_methods = sorted(set(descriptor["methods"]) | set(additions[role]))
        if (
            {k: v for k, v in original.items() if k != "descriptor"}
            != {k: v for k, v in successor.items() if k != "descriptor"}
            or {
                k: v
                for k, v in descriptor.items()
                if k not in {"methods", "capability_id"}
            }
            != {
                k: v
                for k, v in updated.items()
                if k not in {"methods", "capability_id"}
            }
            or updated["methods"] != expected_methods
        ):
            raise UpgradeError("upgrade_unrequested_authority_change")
        profile = original["profile"]
        filename = str(
            Path(profile["client_directory"]) / profile["client_config_filename"]
        )
        allowed_files.add(filename)
        expected_config = json.loads(_metadata(before[filename]))
        expected_config["capability"] = updated
        if json.loads(_metadata(after[filename])) != expected_config:
            raise UpgradeError("upgrade_client_binding_changed")
    added_files = set()
    if provision_receiving_controller:
        profile = profiles.host_capability_profile("receiving-controller")
        if any(row["profile"] == profile for row in old["capabilities"]):
            raise UpgradeError("upgrade_controller_already_issued")
        row = new["capabilities"][-1]
        slot = profiles.host_capability_slot(
            old["runtime_label"], "receiving-controller"
        )
        directory = profile["client_directory"]
        filename = directory + "/" + profile["client_config_filename"]
        key_filename = directory + "/" + profile["client_key_filename"]
        key = after.get(key_filename)
        if not isinstance(key, bytes) or len(key) != 32:
            raise UpgradeError("upgrade_controller_binding_changed")
        descriptor = row["descriptor"]
        if receiving_controller_lifetime == CONTROLLER_LIFETIME and descriptor[
            "not_after_ms"
        ] != _controller_grant_expiry(old, descriptor["not_before_ms"]):
            raise UpgradeError("upgrade_controller_lifetime_conflict")
        expected = create_capability(
            key,
            client_id=f"client:host:{old['runtime_label']}:receiving-controller",
            methods=sorted(
                profiles.OPTIONAL_HOST_CAPABILITY_PROFILES["receiving-controller"]
            ),
            not_before_ms=descriptor["not_before_ms"],
            not_after_ms=descriptor["not_after_ms"],
        )
        if row != dict(
            descriptor=expected.descriptor,
            profile=profile,
            runtime_id=old["runtime_id"],
            secret_slot=slot,
        ) or json.loads(_metadata(after[filename])) != dict(
            schema="dm.local.client-config/v3",
            capability=expected.descriptor,
            expected_server=old["local_origin"],
            runtime_id=old["runtime_id"],
            runtime_label=old["runtime_label"],
        ):
            raise UpgradeError("upgrade_controller_binding_changed")
        added_files = {directory + "/", filename, key_filename}
    if (
        found != set(additions)
        or renewed != renew_receiving_controller
        or set(before) | added_files | _created_keystore_lock(before, after)
        != set(after)
        or any(
            before[name] != after[name] for name in before if name not in allowed_files
        )
    ):
        raise UpgradeError("upgrade_history_or_unrelated_files_changed")


def _authority_successor(before: _Snapshot, after: _Snapshot, chain: bytes) -> None:
    """Permit exactly what the verified chain says, and one custody advance."""
    old = json.loads(_metadata(before["runtime.json"]))
    new = json.loads(_metadata(after["runtime.json"]))
    received = verify_chain(chain, old)
    if received.state != "update" or received.candidate is None:
        raise UpgradeError("authority_update_not_applicable")
    expected = copy.deepcopy(dict(received.candidate))
    expected["keystore"]["counter"] += 1
    if new != expected:
        raise UpgradeError("upgrade_identity_or_history_changed")
    allowed = {"runtime.json", "custody.json", ".custody.json.highwater"}
    if (
        before.get(PENDING_FILENAME) != chain
        or (set(before) - {PENDING_FILENAME}) | _created_keystore_lock(before, after)
        != set(after)
        or any(
            before[name] != after[name]
            for name in before
            if name not in allowed | {PENDING_FILENAME}
        )
    ):
        raise UpgradeError("upgrade_history_or_unrelated_files_changed")


def stage_capabilities(
    *,
    source: Path,
    transaction: Path,
    expected_source_sha256: str,
    expected_counter: int,
    expected_control_head: str,
    expected_being_ref: str,
    expected_origin: dict[str, Any],
    add_methods: dict[str, list[str]],
    expires_at_ms: int,
    password: bytes,
    externally_quiesced: bool,
    provision_receiving_controller: bool = False,
    renew_receiving_controller: bool = False,
    profile_renewal_not_after_ms: int | None = None,
) -> dict[str, Any]:
    """Issue only owner-requested missing methods, retaining all keys and identity.

    This is a signed bundle successor, never a capability-file edit. Optional
    controller renewal uses still-valid original owner roles. Explicit V8 profile
    renewal instead validates current signed body authority and existing custody,
    renewing only active local profiles that are expired or inside their renewal
    window (see profile_renewal_due) without adding methods or keys.
    Both retain the original until exact atomic publication.
    """
    if not externally_quiesced or not 1 <= len(password) <= 4096:
        raise UpgradeError("upgrade_quiescence_and_password_required")
    if transaction.parent != source.parent or transaction == source:
        raise UpgradeError("upgrade_sibling_transaction_required")
    if (
        type(provision_receiving_controller) is not bool
        or type(renew_receiving_controller) is not bool
        or (provision_receiving_controller and renew_receiving_controller)
        or (renew_receiving_controller and add_methods != {})
    ):
        raise UpgradeError("upgrade_invalid_controller_selection")
    renewal_requested = profile_renewal_not_after_ms is not None
    if renewal_requested and (
        type(profile_renewal_not_after_ms) is not int
        or add_methods != {}
        or provision_receiving_controller
        or renew_receiving_controller
    ):
        raise UpgradeError("upgrade_invalid_profile_renewal")
    additions = (
        {}
        if add_methods == {}
        and (
            provision_receiving_controller
            or renew_receiving_controller
            or renewal_requested
        )
        else _additions(add_methods)
    )
    code = Path(__file__).resolve().parent.parent
    with _locks(source):
        snapshot = _snapshot(source)
        if _inventory(snapshot) != expected_source_sha256:
            raise UpgradeError("upgrade_source_conflict")
        bundle = json.loads(_metadata(snapshot["runtime.json"]))
        if (
            bundle.get("schema") not in {"dm.runtime.bundle/v7", "dm.runtime.bundle/v8"}
            or bundle["keystore"]["filename"] != "custody.json"
        ):
            raise UpgradeError("upgrade_unsupported_current_shape")
        if (
            bundle["keystore"]["counter"] != expected_counter
            or bundle["control_head"] != expected_control_head
            or bundle["manifest"]["being_ref"] != expected_being_ref
            or bundle["local_origin"] != expected_origin
        ):
            raise UpgradeError("upgrade_identity_or_revision_conflict")
        _forward_authorization(
            bundle,
            expires_at_ms,
            renew_receiving_controller=renew_receiving_controller,
            renew_expired_profiles=renewal_requested,
        )
        if renewal_requested and bundle["schema"] != "dm.runtime.bundle/v8":
            raise UpgradeError("upgrade_profile_renewal_requires_v8")
        _validate(source, code, password)
        controller_profile = profiles.host_capability_profile("receiving-controller")
        if provision_receiving_controller and any(
            row["profile"] == controller_profile for row in bundle["capabilities"]
        ):
            raise UpgradeError("upgrade_controller_already_issued")
        controller_rows = [
            row
            for row in bundle["capabilities"]
            if row["profile"] == controller_profile
        ]
        if renew_receiving_controller and (
            bundle["schema"] != "dm.runtime.bundle/v8"
            or len(controller_rows) != 1
            or controller_rows[0]["descriptor"]["not_after_ms"]
            > time.time_ns() // 1_000_000
        ):
            raise UpgradeError("upgrade_expired_controller_required")
        now = _forward_authorization(
            bundle,
            expires_at_ms,
            renew_receiving_controller=renew_receiving_controller,
            renew_expired_profiles=renewal_requested,
        )
        if (
            provision_receiving_controller or renew_receiving_controller
        ) and expires_at_ms > _controller_grant_expiry(bundle, now):
            raise UpgradeError("upgrade_controller_authorization_horizon")
        renewal: dict[str, int] | None = None
        if profile_renewal_not_after_ms is not None:
            if (
                not now
                < expires_at_ms
                <= profile_renewal_not_after_ms
                <= now + profiles.OPERATOR_CAPABILITY_TTL_MS
            ):
                raise UpgradeError("upgrade_profile_renewal_horizon")
            if not any(
                profile_renewal_due(row["descriptor"], now)
                for row in bundle["capabilities"]
            ):
                raise UpgradeError("upgrade_renewable_profile_required")
            renewal = {
                "issued_at_ms": now,
                "not_after_ms": profile_renewal_not_after_ms,
            }
        selected = {
            row["profile"]["role"]: row
            for row in bundle["capabilities"]
            if row["profile"]["schema"] == profiles.OPERATOR_CAPABILITY_PROFILE_SCHEMA
            and row["profile"]["role"] in additions
        }
        if set(selected) != set(additions) or any(
            set(additions[role]) & set(row["descriptor"]["methods"])
            for role, row in selected.items()
        ):
            raise UpgradeError("upgrade_method_missing_or_already_issued")
        transaction.mkdir(mode=0o700)
        _sync(transaction.parent)
        candidate = _copy_capability_trees(snapshot, transaction)
        store = EncryptedKeystore(candidate / "custody.json")
        current = store.open(
            lambda: bytearray(password),
            minimum_counter=expected_counter,
            required_control_head=expected_control_head,
        )
        if current.counter != expected_counter:
            raise UpgradeError("upgrade_custody_revision_conflict")
        changes = {}
        successor_secrets = dict(current.secrets)
        for role, row in selected.items():
            previous = row["descriptor"]
            capability = create_capability(
                current.secrets[row["secret_slot"]],
                client_id=previous["client_id"],
                methods=sorted(set(previous["methods"]) | set(additions[role])),
                not_before_ms=previous["not_before_ms"],
                not_after_ms=previous["not_after_ms"],
                status=previous["status"],
            )
            row["descriptor"] = capability.descriptor
            profile = row["profile"]
            path = (
                candidate
                / profile["client_directory"]
                / profile["client_config_filename"]
            )
            config = json.loads(path.read_bytes())
            config["capability"] = capability.descriptor
            path.unlink()
            _write(path, canonical_bytes(config))
            changes[role] = {
                "added_methods": additions[role],
                "previous_capability_id": previous["capability_id"],
                "capability_id": capability.capability_id,
            }
        if renewal is not None:
            for row in bundle["capabilities"]:
                previous = row["descriptor"]
                if not profile_renewal_due(previous, renewal["issued_at_ms"]):
                    continue
                capability = create_capability(
                    current.secrets[row["secret_slot"]],
                    client_id=previous["client_id"],
                    methods=previous["methods"],
                    not_before_ms=renewal["issued_at_ms"],
                    not_after_ms=_renewed_profile_expiry(
                        bundle, row["profile"], renewal
                    ),
                    status=previous["status"],
                )
                row["descriptor"] = capability.descriptor
                profile = row["profile"]
                path = (
                    candidate
                    / profile["client_directory"]
                    / profile["client_config_filename"]
                )
                config = json.loads(path.read_bytes())
                config["capability"] = capability.descriptor
                path.unlink()
                _write(path, canonical_bytes(config))
                role = profile["role"]
                if profile["schema"] == profiles.HOST_CAPABILITY_PROFILE_SCHEMA:
                    role = "host:" + role
                changes[role] = dict(
                    renewed=True,
                    previous_capability_id=previous["capability_id"],
                    capability_id=capability.capability_id,
                )
        if provision_receiving_controller:
            label = bundle["runtime_label"]
            slot = profiles.host_capability_slot(label, "receiving-controller")
            if slot in successor_secrets:
                raise UpgradeError("upgrade_controller_slot_conflict")
            key = os.urandom(32)
            if key in successor_secrets.values():
                raise UpgradeError("upgrade_controller_key_conflict")
            now = time.time_ns() // 1_000_000
            if now >= expires_at_ms:
                raise UpgradeError("upgrade_authorization_expired")
            capability = create_capability(
                key,
                client_id=f"client:host:{label}:receiving-controller",
                methods=sorted(
                    profiles.OPTIONAL_HOST_CAPABILITY_PROFILES["receiving-controller"]
                ),
                not_before_ms=now,
                not_after_ms=_controller_grant_expiry(bundle, now),
            )
            successor_secrets[slot] = key
            bundle["capabilities"].append(
                dict(
                    descriptor=capability.descriptor,
                    profile=controller_profile,
                    runtime_id=bundle["runtime_id"],
                    secret_slot=slot,
                )
            )
            directory = candidate / controller_profile["client_directory"]
            directory.mkdir(mode=0o700)
            _sync(directory.parent)
            _write(directory / controller_profile["client_key_filename"], key)
            _write(
                directory / controller_profile["client_config_filename"],
                canonical_bytes(
                    dict(
                        schema="dm.local.client-config/v3",
                        capability=capability.descriptor,
                        expected_server=bundle["local_origin"],
                        runtime_id=bundle["runtime_id"],
                        runtime_label=label,
                    )
                ),
            )
            changes["host:receiving-controller"] = dict(
                provisioned=True, capability_id=capability.capability_id
            )
        if renew_receiving_controller:
            row = controller_rows[0]
            previous = row["descriptor"]
            now = _forward_authorization(
                bundle, expires_at_ms, renew_receiving_controller=True
            )
            capability = create_capability(
                current.secrets[row["secret_slot"]],
                client_id=previous["client_id"],
                methods=previous["methods"],
                not_before_ms=now,
                not_after_ms=_controller_grant_expiry(bundle, now),
            )
            row["descriptor"] = capability.descriptor
            path = (
                candidate
                / controller_profile["client_directory"]
                / controller_profile["client_config_filename"]
            )
            config = json.loads(path.read_bytes())
            config["capability"] = capability.descriptor
            path.unlink()
            _write(path, canonical_bytes(config))
            changes["host:receiving-controller"] = dict(
                renewed=True,
                previous_capability_id=previous["capability_id"],
                capability_id=capability.capability_id,
            )
        updated = store.rotate(
            lambda: bytearray(password),
            lambda: bytearray(password),
            expected_counter=current.counter,
            control_head=current.control_head,
            secrets=successor_secrets,
        )
        bundle["keystore"]["counter"] = updated.counter
        bundle["operator_capability_binding"] = (
            profiles.create_operator_capability_binding(
                runtime_id=bundle["runtime_id"],
                runtime_label=bundle["runtime_label"],
                being_ref=expected_being_ref,
                origin=expected_origin,
                signing_seed=current.secrets[bundle["keystore"]["signing_slot"]],
                capability_rows=bundle["capabilities"],
            )
        )
        (candidate / "runtime.json").unlink()
        _write(candidate / "runtime.json", canonical_bytes(bundle))
        _validate(candidate, code, password)
        after = _snapshot(candidate)
        _capability_successor(
            snapshot,
            after,
            additions,
            provision_receiving_controller=provision_receiving_controller,
            renew_receiving_controller=renew_receiving_controller,
            profile_renewal=renewal,
            receiving_controller_lifetime=(
                CONTROLLER_LIFETIME
                if provision_receiving_controller or renew_receiving_controller
                else None
            ),
        )
        if inventory_digest(source) != expected_source_sha256:
            raise UpgradeError("upgrade_source_conflict")
        _forward_authorization(
            json.loads(_metadata(snapshot["runtime.json"])),
            expires_at_ms,
            renew_receiving_controller=renew_receiving_controller,
            renew_expired_profiles=renewal_requested,
        )
        receipt = {
            "schema": "dm.operator.capability-upgrade/v1",
            "source": str(source),
            "transaction": str(transaction),
            "source_sha256": expected_source_sha256,
            "successor_sha256": _inventory(after),
            "counter_before": expected_counter,
            "counter_after": updated.counter,
            "control_head": expected_control_head,
            "being_ref": expected_being_ref,
            "origin": expected_origin,
            "runtime_id": bundle["runtime_id"],
            "expires_at_ms": expires_at_ms,
            "add_methods": additions,
            "changes": changes,
        }
        if provision_receiving_controller:
            receipt["provision_receiving_controller"] = True
        if renew_receiving_controller:
            receipt["renew_receiving_controller"] = True
        if provision_receiving_controller or renew_receiving_controller:
            receipt["receiving_controller_lifetime"] = CONTROLLER_LIFETIME
        if renewal is not None:
            receipt["profile_renewal"] = renewal
        _write(transaction / "ready.json", canonical_bytes(receipt))
        return receipt


def publish(
    *,
    source: Path,
    transaction: Path,
    expected_receipt_sha256: str,
    password: bytes,
    externally_quiesced: bool,
    capability_upgrade: bool = False,
) -> dict[str, Any]:
    """Activate or recover the exact staged transaction, without rewinding.

    If the published tree has changed (including legitimate post-start effects),
    reject, retain ALL evidence, and require a separately reviewed recovery.
    Exact retry after exchange does not reissue keys or extend authorization.
    """
    if not externally_quiesced or not 1 <= len(password) <= 4096:
        raise UpgradeError("upgrade_quiescence_and_password_required")
    if transaction.parent != source.parent or transaction == source:
        raise UpgradeError("upgrade_sibling_transaction_required")
    _path(transaction)
    successor = transaction / "successor"
    with _locks(source), _locks(successor):
        # Securely read the owner-private receipt; caller pins the exact bytes.
        artifacts = _snapshot(transaction)
        raw = _metadata(artifacts["ready.json"])
        if hashlib.sha256(raw).hexdigest() != expected_receipt_sha256:
            raise UpgradeError("upgrade_receipt_conflict")
        receipt = json.loads(raw)
        expected_schema = (
            "dm.operator.capability-upgrade/v1"
            if capability_upgrade
            else "dm.operator.runtime-upgrade/v1"
        )
        if (
            receipt["schema"] != expected_schema
            or receipt["source"] != str(source)
            or receipt["transaction"] != str(transaction)
            or (
                not capability_upgrade
                and (
                    receipt["legacy_revision"] != LEGACY_REVISION
                    or receipt["legacy_sha256"] != LEGACY_SOURCE_SHA256
                )
            )
        ):
            raise UpgradeError("upgrade_receipt_binding_conflict")
        old = receipt["source_sha256"]
        new = receipt["successor_sha256"]
        if inventory_digest(transaction / "checkpoint") != old:
            raise UpgradeError("upgrade_checkpoint_conflict")
        pair = (inventory_digest(source), inventory_digest(successor))
        if pair == (old, new):
            if "published.json" in artifacts:
                raise UpgradeError("upgrade_rewind_detected")
            legacy_bundle = json.loads(_metadata(artifacts["checkpoint/runtime.json"]))
            _forward_authorization(
                legacy_bundle,
                receipt["expires_at_ms"],
                renew_receiving_controller=capability_upgrade
                and receipt.get("renew_receiving_controller", False),
                renew_expired_profiles=capability_upgrade
                and ("profile_renewal" in receipt or "authority_update" in receipt),
            )
            if "authority_update" in receipt:
                _authority_successor(
                    _snapshot(source),
                    _snapshot(successor),
                    _metadata(artifacts["checkpoint/" + PENDING_FILENAME]),
                )
            elif capability_upgrade:
                _capability_successor(
                    _snapshot(source),
                    _snapshot(successor),
                    receipt["add_methods"],
                    provision_receiving_controller=receipt.get(
                        "provision_receiving_controller", False
                    ),
                    renew_receiving_controller=receipt.get(
                        "renew_receiving_controller", False
                    ),
                    profile_renewal=receipt.get("profile_renewal"),
                    receiving_controller_lifetime=receipt.get(
                        "receiving_controller_lifetime"
                    ),
                )
            _validate(successor, Path(__file__).resolve().parent.parent, password)
            if capability_upgrade:
                _forward_authorization(
                    json.loads((successor / "runtime.json").read_bytes()),
                    receipt["expires_at_ms"],
                    renew_expired_profiles="authority_update" in receipt,
                )
            if (inventory_digest(source), inventory_digest(successor)) != (old, new):
                raise UpgradeError("upgrade_source_or_candidate_conflict")
            # Fresh publication needs live authority AFTER validation and final
            # inventory I/O, immediately before exchange. The committed (new, old)
            # branch intentionally bypasses admission: it acknowledges exact bytes.
            _forward_authorization(
                legacy_bundle,
                receipt["expires_at_ms"],
                renew_receiving_controller=capability_upgrade
                and receipt.get("renew_receiving_controller", False),
                renew_expired_profiles=capability_upgrade
                and ("profile_renewal" in receipt or "authority_update" in receipt),
            )
            _exchange(source, successor)
        elif pair != (new, old):
            raise UpgradeError("upgrade_ambiguous_state_preserved")
        # Covers lost return after exchange and before either parent fsync.
        _sync(source.parent)
        _sync(transaction)
        if (inventory_digest(source), inventory_digest(successor)) != (new, old):
            raise UpgradeError("upgrade_ambiguous_state_preserved")
        result = dict(
            schema=(
                "dm.operator.capability-upgrade-publication/v1"
                if capability_upgrade
                else "dm.operator.runtime-upgrade-publication/v1"
            ),
            state="published",
            ready_sha256=expected_receipt_sha256,
            source=str(source),
            successor_sha256=new,
            checkpoint=str(transaction / "checkpoint"),
            counter_after=receipt["counter_after"],
        )
        encoded = canonical_bytes(result)
        if "published.json" in artifacts:
            if artifacts["published.json"] != encoded:
                raise UpgradeError("upgrade_publication_receipt_conflict")
        else:
            _write_whole(transaction / "published.json", encoded)
        return result


def profile_renewal_status(source: Path, now_ms: int | None = None) -> dict[str, Any]:
    """Read-only renewal schedule of one body's local profiles; no custody read."""
    source = Path(source)
    snapshot = _snapshot(source)
    bundle = json.loads(_metadata(snapshot["runtime.json"]))
    now = time.time_ns() // 1_000_000 if now_ms is None else now_ms
    active = [
        row["descriptor"]
        for row in bundle.get("capabilities", [])
        if row["descriptor"]["status"] == "active"
    ]
    return {
        "schema": "dm.operator.profile-renewal-status/v1",
        "bundle_schema": bundle.get("schema"),
        "profiles": len(active),
        "due": sum(profile_renewal_due(row, now) for row in active),
        "expired": sum(row["not_after_ms"] <= now for row in active),
        "earliest_not_after_ms": min(
            (row["not_after_ms"] for row in active), default=None
        ),
        "next_due_ms": min(
            (row["not_after_ms"] - profile_renewal_window_ms(row) for row in active),
            default=None,
        ),
    }


def _compact_automatic_renewal(source: Path, transaction: Path) -> None:
    """Retain only the changed files of a published automatic renewal.

    After publication the successor directory holds the previous tree, which is
    byte-identical to the checkpoint. Every checkpoint file whose bytes equal
    the live tree (history, ledger, request journals) is likewise a duplicate.
    Keep the receipts and the previous versions of the files the renewal
    replaced (bundle, custody, client bindings) instead of two full copies of
    a possibly large runtime on a disk shared by every body on the host.
    """
    import shutil

    if not (transaction / "published.json").is_file():
        raise UpgradeError("upgrade_publication_required")
    shutil.rmtree(transaction / "successor")
    checkpoint = transaction / "checkpoint"
    live = _snapshot(source)
    for name, data in _snapshot(checkpoint).items():
        if name.endswith("/") or name not in live:
            continue
        current = live[name]
        same = (
            data.sha256 == current.sha256
            if isinstance(data, _StreamedLedger)
            and isinstance(current, _StreamedLedger)
            else data == current
        )
        if same:
            (checkpoint / name).unlink()
    for directory in sorted(
        (path for path in checkpoint.rglob("*") if path.is_dir()),
        key=lambda path: len(path.parts),
        reverse=True,
    ):
        if not any(directory.iterdir()):
            directory.rmdir()
    _write(transaction / "compacted.json", canonical_bytes({"compacted": True}))
    _sync(transaction)


def _prune_automatic_renewals(
    source: Path, keep: Path, prefix: str = AUTOMATIC_RENEWAL_PREFIX
) -> None:
    """Keep only the newest published automatic transaction as rollback evidence.

    Ready but unpublished (ambiguous) transactions are retained for owner
    review; staging that never became ready is discarded before each attempt.
    """
    import shutil

    prefix = "." + source.name + prefix
    for item in source.parent.iterdir():
        if (
            item == keep
            or not item.name.startswith(prefix)
            or item.is_symlink()
            or not item.is_dir()
            or not (item / "published.json").is_file()
        ):
            continue
        shutil.rmtree(item)
    _sync(source.parent)


def _discard_unstaged_automatic_renewals(
    source: Path, prefix: str = AUTOMATIC_RENEWAL_PREFIX
) -> None:
    """Remove automatic renewal staging that never became ready.

    A transaction without ready.json was never handed to publish, so the live
    tree never changed for it: it only holds the full copies (checkpoint,
    validation, legacy code) that a killed or rejected attempt left behind.
    Every retry adds another such copy of a possibly large runtime on a disk
    shared by every body on the host. Ready or published transactions are
    never touched here.
    """
    import shutil

    prefix = "." + source.name + prefix
    removed = False
    for item in source.parent.iterdir():
        ready = item / "ready.json"
        if (
            not item.name.startswith(prefix)
            or item.is_symlink()
            or not item.is_dir()
            or ready.exists()
            or ready.is_symlink()
        ):
            continue
        shutil.rmtree(item)
        removed = True
    if removed:
        _sync(source.parent)


def renew_due_profiles(
    *,
    source: Path,
    password: bytes,
    externally_quiesced: bool,
) -> dict[str, Any]:
    """Body-owned maintenance: renew due local profiles through stage + publish.

    The caller is the body's own supervisor, before it starts (or after it has
    stopped) the runtime that consumes this tree. Pins are read from the current
    signed bundle and every existing check still applies: exact inventory,
    custody counter and control head, signed runtime validation of source and
    successor, the strict successor comparison and atomic exchange. Nothing is
    renewed when no active row is due, so this is not a periodic extender.
    """
    if not externally_quiesced or not 1 <= len(password) <= 4096:
        raise UpgradeError("upgrade_quiescence_and_password_required")
    source = Path(source)
    _path(source)
    status = profile_renewal_status(source)
    if status["bundle_schema"] != "dm.runtime.bundle/v8":
        return {**status, "state": "unsupported"}
    if not status["due"]:
        return {**status, "state": "not-due"}
    with _locks(source):
        _discard_unstaged_automatic_renewals(source)
    snapshot = _snapshot(source)
    bundle = json.loads(_metadata(snapshot["runtime.json"]))
    now = time.time_ns() // 1_000_000
    transaction = source.parent / (
        "." + source.name + AUTOMATIC_RENEWAL_PREFIX + f"{now}-{os.urandom(4).hex()}"
    )
    try:
        ready = stage_capabilities(
            source=source,
            transaction=transaction,
            expected_source_sha256=_inventory(snapshot),
            expected_counter=bundle["keystore"]["counter"],
            expected_control_head=bundle["control_head"],
            expected_being_ref=bundle["manifest"]["being_ref"],
            expected_origin=bundle["local_origin"],
            add_methods={},
            expires_at_ms=now + AUTOMATIC_RENEWAL_REQUEST_MS,
            password=password,
            externally_quiesced=externally_quiesced,
            profile_renewal_not_after_ms=now
            + profiles.OPERATOR_CAPABILITY_TTL_MS
            - AUTOMATIC_RENEWAL_MARGIN_MS,
        )
    except BaseException:
        # A rejected stage leaves no ready receipt and changed nothing live.
        # A killed one is removed by the next due attempt's sweep above.
        try:
            with _locks(source):
                _discard_unstaged_automatic_renewals(source)
        except (OSError, UpgradeError):
            pass
        raise
    published = publish(
        source=source,
        transaction=transaction,
        expected_receipt_sha256=hashlib.sha256(
            (transaction / "ready.json").read_bytes()
        ).hexdigest(),
        password=password,
        externally_quiesced=externally_quiesced,
        capability_upgrade=True,
    )
    _compact_automatic_renewal(source, transaction)
    _prune_automatic_renewals(source, transaction)
    after = profile_renewal_status(source)
    return {
        **after,
        "state": "renewed",
        "renewed": len(ready["changes"]),
        "counter_after": published["counter_after"],
        "renewed_not_after_ms": ready["profile_renewal"]["not_after_ms"],
    }


def authority_update_status(source: Path) -> dict[str, Any]:
    """Read-only: the retained chain's meaning, or an update left unreceipted.

    Only a live tree that is exactly the staged successor lacks a receipt; a
    staging that never reached the exchange claims nothing about the live tree.
    """
    source = Path(source)
    status = pending_status(source)
    if status["state"] == "none":
        ready = _ready_authority_updates(source)
        if ready:
            live = inventory_digest(source)
            if any(receipt.get("successor_sha256") == live for _, receipt in ready):
                return {**status, "state": "unacknowledged"}
    return status


def _ready_authority_updates(source: Path) -> list[tuple[Path, dict[str, Any]]]:
    """Authority updates staged completely and without a publication receipt."""
    prefix = "." + source.name + AUTHORITY_UPDATE_PREFIX
    return [
        (item, json.loads((item / "ready.json").read_bytes()))
        for item in sorted(source.parent.iterdir())
        if item.name.startswith(prefix)
        and not item.is_symlink()
        and (item / "ready.json").is_file()
        and not (item / "published.json").exists()
    ]


def _discard_unexchanged_authority_updates(source: Path) -> None:
    """Remove a ready update whose exchange provably never happened.

    The exchange is atomic and leaves the previous tree where the successor was.
    A successor directory that still holds exactly the staged successor was
    therefore never exchanged, whatever the live tree did since. Anything else
    is ambiguous and stays. The receipt goes first: an interrupted removal is
    then an ordinary unstaged leftover. The caller holds the locks.
    """
    import shutil

    for item, receipt in _ready_authority_updates(source):
        try:
            staged = inventory_digest(item / "successor")
        except (OSError, UpgradeError):
            continue
        if (
            receipt.get("source") != str(source)
            or receipt.get("transaction") != str(item)
            or receipt.get("source_sha256") == staged
            or receipt.get("successor_sha256") != staged
        ):
            continue
        (item / "ready.json").unlink()
        _sync(item)
        shutil.rmtree(item)
        _sync(source.parent)


def _acknowledge_authority_updates(source: Path, password: bytes) -> bool:
    """Finish the receipt of an update whose exchange already happened.

    A stop between the atomic exchange and the publication receipt leaves the
    live tree updated without its evidence. ``publish`` recognizes that exact
    state and only writes the receipt; it never applies anything again.
    """
    acknowledged = False
    for item, receipt in _ready_authority_updates(source):
        if receipt.get("successor_sha256") != inventory_digest(source):
            continue
        raw = (item / "ready.json").read_bytes()
        publish(
            source=source,
            transaction=item,
            expected_receipt_sha256=hashlib.sha256(raw).hexdigest(),
            password=password,
            externally_quiesced=True,
            capability_upgrade=True,
        )
        _compact_automatic_renewal(source, item)
        _prune_automatic_renewals(source, item, AUTHORITY_UPDATE_PREFIX)
        acknowledged = True
    return acknowledged


def apply_authority_update(
    *, source: Path, password: bytes, externally_quiesced: bool
) -> dict[str, Any]:
    """Apply the verified authority chain that a sibling delivered to this body.

    The caller is the body's own supervisor while it holds the runtime stopped.
    The chain is verified again against the current signed bundle. The body
    keeps its keys, identity, journals and local grants; its authority, history
    and peer list follow what the holders signed, and custody binds to the new
    control head, all in one atomic tree exchange. A chain that retires this body
    is never applied: it is reported, and the retained chain stays as evidence.
    A chain that cannot be applied is discarded; the next exchange brings it again.
    """
    schema = "dm.operator.authority-update/v1"
    if not externally_quiesced or not 1 <= len(password) <= 4096:
        raise UpgradeError("upgrade_quiescence_and_password_required")
    source = Path(source)
    _path(source)
    acknowledged = _acknowledge_authority_updates(source, password)
    with _locks(source):
        _discard_unexchanged_authority_updates(source)
        _discard_unstaged_automatic_renewals(source, AUTHORITY_UPDATE_PREFIX)
    chain = read_pending(source)
    if chain is None:
        return {"schema": schema, "state": "applied" if acknowledged else "none"}
    try:
        received = verify_chain(chain, read_bundle(source))
    except AuthorityChainError as exception:
        discard_pending(source)
        return {"schema": schema, "state": "rejected", "code": exception.code}
    if received.state == "retired":
        return {"schema": schema, "state": "retired"}
    if received.state == "current" or received.candidate is None:
        discard_pending(source)
        return {"schema": schema, "state": "none"}
    now = time.time_ns() // 1_000_000
    transaction = source.parent / (
        "." + source.name + AUTHORITY_UPDATE_PREFIX + f"{now}-{os.urandom(4).hex()}"
    )
    code = Path(__file__).resolve().parent.parent
    try:
        with _locks(source):
            snapshot = _snapshot(source)
            bundle = json.loads(_metadata(snapshot["runtime.json"]))
            _validate(source, code, password)
            transaction.mkdir(mode=0o700)
            _sync(transaction.parent)
            candidate = _copy_capability_trees(snapshot, transaction)
            successor = copy.deepcopy(dict(received.candidate))
            updated = EncryptedKeystore(candidate / "custody.json").rotate(
                lambda: bytearray(password),
                lambda: bytearray(password),
                expected_counter=bundle["keystore"]["counter"],
                control_head=successor["control_head"],
            )
            successor["keystore"]["counter"] = updated.counter
            (candidate / "runtime.json").unlink()
            _write(candidate / "runtime.json", canonical_bytes(successor))
            (candidate / PENDING_FILENAME).unlink()
            _sync(candidate)
            _validate(candidate, code, password)
            after = _snapshot(candidate)
            _authority_successor(snapshot, after, chain)
            receipt = {
                "schema": "dm.operator.capability-upgrade/v1",
                "source": str(source),
                "transaction": str(transaction),
                "source_sha256": _inventory(snapshot),
                "successor_sha256": _inventory(after),
                "counter_before": bundle["keystore"]["counter"],
                "counter_after": updated.counter,
                "expires_at_ms": now + AUTOMATIC_RENEWAL_REQUEST_MS,
                "authority_update": {
                    "chain_sha256": hashlib.sha256(chain).hexdigest(),
                    "epochs": len(successor["authority_history"])
                    - len(bundle["authority_history"]),
                    "control_head": successor["control_head"],
                },
            }
            _write_whole(transaction / "ready.json", canonical_bytes(receipt))
        published = publish(
            source=source,
            transaction=transaction,
            expected_receipt_sha256=hashlib.sha256(
                (transaction / "ready.json").read_bytes()
            ).hexdigest(),
            password=password,
            externally_quiesced=externally_quiesced,
            capability_upgrade=True,
        )
    except BaseException:
        # Nothing live changed unless the exchange happened, which the next
        # start acknowledges. Without this discard a failing chain would ask
        # for one restart after another.
        try:
            with _locks(source):
                _discard_unexchanged_authority_updates(source)
                _discard_unstaged_automatic_renewals(source, AUTHORITY_UPDATE_PREFIX)
                discard_pending(source)
        except (OSError, UpgradeError):
            pass
        raise
    _compact_automatic_renewal(source, transaction)
    _prune_automatic_renewals(source, transaction, AUTHORITY_UPDATE_PREFIX)
    return {
        "schema": schema,
        "state": "applied",
        "epochs": receipt["authority_update"]["epochs"],
        "counter_after": published["counter_after"],
    }


def _legacy_time(bundle: dict[str, Any]) -> None:
    now = time.time_ns() // 1000000
    if any(
        not row["descriptor"]["not_before_ms"]
        <= now
        < row["descriptor"]["not_after_ms"]
        for row in bundle["capabilities"]
    ):
        raise UpgradeError("rollback_legacy_authorization_expired")


def _rollback_context(source: Path, transaction: Path, pin: str) -> dict[str, Any]:
    artifacts = _snapshot(transaction)
    raw = _metadata(artifacts["ready.json"])
    forward = json.loads(raw)
    if (
        hashlib.sha256(raw).hexdigest() != pin
        or forward["schema"] != "dm.operator.runtime-upgrade/v1"
        or forward["source"] != str(source)
        or forward["transaction"] != str(transaction)
        or forward["legacy_revision"] != LEGACY_REVISION
        or forward["legacy_sha256"] != LEGACY_SOURCE_SHA256
        or inventory_digest(transaction / "checkpoint") != forward["source_sha256"]
        or inventory_digest(transaction / "successor") != forward["source_sha256"]
        or _inventory(_snapshot(transaction / "legacy-code", private=False))
        != LEGACY_SOURCE_SHA256
        or forward["counter_after"] != forward["counter_before"] + 1
    ):
        raise UpgradeError("rollback_forward_binding_conflict")
    return dict(forward)


def _rollback_guard(
    source: Path, transaction: Path, password: bytes, quiesced: bool
) -> None:
    if not quiesced or not 1 <= len(password) <= 4096:
        raise UpgradeError("upgrade_quiescence_and_password_required")
    if transaction.parent != source.parent or transaction == source:
        raise UpgradeError("upgrade_sibling_transaction_required")
    _path(transaction)


def stage_rollback(
    *,
    source: Path,
    transaction: Path,
    expected_receipt_sha256: str,
    password: bytes,
    externally_quiesced: bool,
) -> dict[str, Any]:
    """Prepare only an exact pre-effect reverse conversion, never restore custody.

    The forward ready pin is the explicit request binding. Failed partial stages
    are retained and refuse; an existing complete stage never rotates again.
    """
    _rollback_guard(source, transaction, password, externally_quiesced)
    with (
        _locks(source),
        (
            _locks(transaction / "rollback")
            if (transaction / "rollback").exists()
            else nullcontext()
        ),
    ):
        forward = _rollback_context(source, transaction, expected_receipt_sha256)
        ready_path = transaction / "rollback-ready.json"
        if ready_path.exists():
            ready = json.loads(_metadata(_snapshot(transaction)["rollback-ready.json"]))
            _check_reverse(ready, forward, expected_receipt_sha256, source, transaction)
            pair = (
                inventory_digest(source),
                inventory_digest(transaction / "rollback"),
            )
            if pair not in (
                (ready["source_sha256"], ready["successor_sha256"]),
                (ready["successor_sha256"], ready["source_sha256"]),
            ):
                raise UpgradeError("rollback_ambiguous_state_preserved")
            return dict(ready)
        snapshot = _snapshot(source)
        if _inventory(snapshot) != forward["successor_sha256"]:
            raise UpgradeError("rollback_posteffect_or_unpublished_source")
        old = _snapshot(transaction / "checkpoint")
        _legacy_time(json.loads(_metadata(old["runtime.json"])))
        # Validator/open may initialize files: operate only on a disposable copy.
        validation = transaction / "rollback-validation"
        _copy(old, validation)
        _validate(validation, transaction / "legacy-code", password)
        if inventory_digest(validation) != forward["source_sha256"]:
            raise UpgradeError("rollback_legacy_validation_changed_copy")
        legacy_bundle = json.loads(_metadata(old["runtime.json"]))
        legacy = EncryptedKeystore(validation / "custody.json").open(
            lambda: bytearray(password)
        )
        candidate = transaction / "rollback"
        _copy(snapshot, candidate)
        store = EncryptedKeystore(candidate / "custody.json")
        current = store.open(
            lambda: bytearray(password),
            minimum_counter=forward["counter_after"],
            required_control_head=forward["control_head"],
        )
        if current.counter != forward["counter_after"]:
            raise UpgradeError("rollback_counter_conflict")
        bundle = json.loads(_metadata(snapshot["runtime.json"]))
        retired = {row["secret_slot"] for row in bundle["capabilities"]}
        secrets = {
            key: value for key, value in current.secrets.items() if key not in retired
        }
        legacy_slots = {row["secret_slot"] for row in legacy_bundle["capabilities"]}
        for slot in legacy_slots:
            secrets[slot] = legacy.secrets[slot]
        if secrets != legacy.secrets:
            raise UpgradeError("rollback_identity_conflict")
        updated = store.rotate(
            lambda: bytearray(password),
            lambda: bytearray(password),
            expected_counter=current.counter,
            control_head=current.control_head,
            secrets=secrets,
        )
        for key in ("runtime_id", "runtime_label", "operator_capability_binding"):
            bundle.pop(key)
        bundle["capabilities"] = legacy_bundle["capabilities"]
        bundle["keystore"]["counter"] = updated.counter
        # Restore only the authorized legacy client pair, not encrypted custody.
        for name, data in {
            "runtime.json": canonical_bytes(bundle),
            "client.json": _metadata(old["client.json"]),
            "client.key": _metadata(old["client.key"]),
        }.items():
            (candidate / name).unlink()
            _write(candidate / name, data)
        before_validation = inventory_digest(candidate)
        _validate(candidate, transaction / "legacy-code", password)
        if inventory_digest(candidate) != before_validation:
            raise UpgradeError("rollback_validation_changed_candidate")
        if inventory_digest(source) != forward["successor_sha256"]:
            raise UpgradeError("rollback_posteffect_or_unpublished_source")
        ready = dict(
            schema="dm.operator.runtime-rollback/v1",
            source=str(source),
            transaction=str(transaction),
            forward_ready_sha256=expected_receipt_sha256,
            source_sha256=forward["successor_sha256"],
            successor_sha256=before_validation,
            counter_before=current.counter,
            counter_after=updated.counter,
        )
        _write(ready_path, canonical_bytes(ready))
        return ready


def _check_reverse(
    ready: dict[str, Any],
    forward: dict[str, Any],
    pin: str,
    source: Path,
    transaction: Path,
) -> None:
    if (
        set(ready)
        != {
            "schema",
            "source",
            "transaction",
            "forward_ready_sha256",
            "source_sha256",
            "successor_sha256",
            "counter_before",
            "counter_after",
        }
        or ready["schema"] != "dm.operator.runtime-rollback/v1"
        or ready["source"] != str(source)
        or ready["transaction"] != str(transaction)
        or ready["forward_ready_sha256"] != pin
        or ready["source_sha256"] != forward["successor_sha256"]
        or ready["counter_before"] != forward["counter_after"]
        or ready["counter_after"] != forward["counter_after"] + 1
    ):
        raise UpgradeError("rollback_ready_binding_conflict")


def publish_rollback(
    *,
    source: Path,
    transaction: Path,
    expected_receipt_sha256: str,
    password: bytes,
    externally_quiesced: bool,
) -> dict[str, Any]:
    """Exchange the exact approved reverse candidate; exact retry issues no keys."""
    _rollback_guard(source, transaction, password, externally_quiesced)
    candidate = transaction / "rollback"
    with _locks(source), _locks(candidate):
        artifacts = _snapshot(transaction)
        raw = _metadata(artifacts["rollback-ready.json"])
        if hashlib.sha256(raw).hexdigest() != expected_receipt_sha256:
            raise UpgradeError("rollback_receipt_conflict")
        ready = json.loads(raw)
        pin = ready["forward_ready_sha256"]
        forward = _rollback_context(source, transaction, pin)
        _check_reverse(ready, forward, pin, source, transaction)
        old, new = ready["source_sha256"], ready["successor_sha256"]
        pair = (inventory_digest(source), inventory_digest(candidate))
        if pair == (old, new):
            if "rolled-back.json" in artifacts:
                raise UpgradeError("rollback_rewind_detected")
            expected_bundle = json.loads(
                _metadata(artifacts["checkpoint/runtime.json"])
            )
            expected_bundle["keystore"]["counter"] = ready["counter_after"]
            candidate_snapshot = _snapshot(candidate)
            if (
                json.loads(_metadata(candidate_snapshot["runtime.json"]))
                != expected_bundle
                or json.loads(_metadata(candidate_snapshot["custody.json"]))["counter"]
                != ready["counter_after"]
            ):
                raise UpgradeError("rollback_candidate_contract_conflict")
            _legacy_time(json.loads(_metadata(candidate_snapshot["runtime.json"])))
            _validate(candidate, transaction / "legacy-code", password)
            _legacy_time(json.loads(_metadata(_snapshot(candidate)["runtime.json"])))
            if (inventory_digest(source), inventory_digest(candidate)) != (old, new):
                raise UpgradeError("rollback_source_or_candidate_conflict")
            _exchange(source, candidate)
        elif pair != (new, old):
            raise UpgradeError("rollback_ambiguous_state_preserved")
        _sync(source.parent)
        _sync(transaction)
        if (inventory_digest(source), inventory_digest(candidate)) != (new, old):
            raise UpgradeError("rollback_ambiguous_state_preserved")
        result = dict(
            schema="dm.operator.runtime-rollback-publication/v1",
            state="rolled-back",
            ready_sha256=expected_receipt_sha256,
            source=str(source),
            successor_sha256=new,
            counter_after=ready["counter_after"],
        )
        encoded = canonical_bytes(result)
        if "rolled-back.json" in artifacts:
            if artifacts["rolled-back.json"] != encoded:
                raise UpgradeError("rollback_publication_receipt_conflict")
        else:
            temporary = transaction / (".rolled-back-" + os.urandom(16).hex())
            _write(temporary, encoded)
            os.rename(temporary, transaction / "rolled-back.json")
            _sync(transaction)
        return result


def _read_request(
    path: Path, expected_sha256: str, *, capability_upgrade: bool = False
) -> dict[str, Any]:
    _path(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077
        ):
            raise UpgradeError("upgrade_unsafe_request")
        data = stream.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024 or hashlib.sha256(data).hexdigest() != expected_sha256:
        raise UpgradeError("upgrade_request_conflict")
    request = json.loads(data)
    fields = {
        "source",
        "transaction",
        "legacy_source",
        "legacy_sha256",
        "expected_source_sha256",
        "expected_counter",
        "expected_control_head",
        "expected_being_ref",
        "expected_origin",
        "expires_at_ms",
    }
    if capability_upgrade:
        fields -= {"legacy_source", "legacy_sha256"}
        fields.add("add_methods")
        if isinstance(request, dict) and "profile_renewal_not_after_ms" in request:
            if type(request["profile_renewal_not_after_ms"]) is not int:
                raise UpgradeError("upgrade_invalid_profile_renewal")
            fields.add("profile_renewal_not_after_ms")
        for field in ("provision_receiving_controller", "renew_receiving_controller"):
            if isinstance(request, dict) and field in request:
                if type(request[field]) is not bool:
                    raise UpgradeError("upgrade_invalid_controller_selection")
                fields.add(field)
    if not isinstance(request, dict) or set(request) != fields:
        raise UpgradeError("upgrade_invalid_request")
    for key in {"source", "transaction", "legacy_source"} & fields:
        request[key] = Path(request[key])
    return request


def main(argv: list[str] | None = None) -> int:
    """Owner CLI: inventory; stage a reviewed request; publish/exact recovery.

    Rollback is a new monotonic pre-effect conversion, not a directory rewind.
    The checkpoint never authorizes post-effect recovery. Runtime/Cluster lifecycle
    and installed-package provenance remain separately reviewed owner actions.
    """
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    inventory = commands.add_parser(
        "inventory", help="read-only source inventory digest"
    )
    inventory.add_argument("--source", type=Path, required=True)
    staging = commands.add_parser(
        "stage", help="stage an exact owner-reviewed JSON request"
    )
    staging.add_argument("--request", type=Path, required=True)
    staging.add_argument("--request-sha256", required=True)
    capability_staging = commands.add_parser(
        "stage-capabilities", help="issue exactly requested missing profile methods"
    )
    capability_staging.add_argument("--request", type=Path, required=True)
    capability_staging.add_argument("--request-sha256", required=True)
    capability_publication = commands.add_parser(
        "publish-capabilities", help="publish the exact scoped capability successor"
    )
    renewal_status = commands.add_parser(
        "profile-renewal-status", help="read-only local profile renewal schedule"
    )
    renewal_status.add_argument("--source", type=Path, required=True)
    due_renewal = commands.add_parser(
        "renew-due-profiles",
        help="body-owned renewal of expired or in-window local profiles",
    )
    due_renewal.add_argument("--source", type=Path, required=True)
    update_status = commands.add_parser(
        "authority-update-status",
        help="read-only: what a chain delivered by a sibling says about this body",
    )
    update_status.add_argument("--source", type=Path, required=True)
    authority_update = commands.add_parser(
        "apply-authority-update",
        help="body-owned application of a verified authority chain while stopped",
    )
    authority_update.add_argument("--source", type=Path, required=True)
    publication = commands.add_parser(
        "publish", help="atomic activation or exact interrupted retry"
    )
    reverse_stage = commands.add_parser(
        "stage-rollback", help="prepare pre-effect monotonic legacy conversion"
    )
    reverse_publish = commands.add_parser(
        "publish-rollback", help="publish or retry approved reverse conversion"
    )
    for command in (
        publication,
        capability_publication,
        reverse_stage,
        reverse_publish,
    ):
        command.add_argument("--source", type=Path, required=True)
        command.add_argument("--transaction", type=Path, required=True)
        command.add_argument("--ready-sha256", required=True)
    for command in (
        staging,
        capability_staging,
        publication,
        capability_publication,
        reverse_stage,
        reverse_publish,
        due_renewal,
        authority_update,
    ):
        command.add_argument("--password-fd", type=int, required=True)
        command.add_argument(
            "--externally-quiesced", action="store_true", required=True
        )
    args = parser.parse_args(argv)
    password = bytearray()
    try:
        if args.command == "inventory":
            print(inventory_digest(args.source))
            return 0
        if args.command == "profile-renewal-status":
            print(canonical_bytes(profile_renewal_status(args.source)).decode())
            return 0
        if args.command == "authority-update-status":
            print(canonical_bytes(authority_update_status(args.source)).decode())
            return 0
        # Read to EOF, bounded; no password argv, environment, prompt or logs.
        with os.fdopen(os.dup(args.password_fd), "rb") as stream:
            password.extend(stream.read(4097))
        if not 1 <= len(password) <= 4096:
            raise UpgradeError("upgrade_invalid_password_length")
        if args.command == "renew-due-profiles":
            result = renew_due_profiles(
                source=args.source,
                password=bytes(password),
                externally_quiesced=args.externally_quiesced,
            )
        elif args.command == "apply-authority-update":
            result = apply_authority_update(
                source=args.source,
                password=bytes(password),
                externally_quiesced=args.externally_quiesced,
            )
        elif args.command in {"stage", "stage-capabilities"}:
            is_capability = args.command == "stage-capabilities"
            staging_operation = stage_capabilities if is_capability else stage
            result = staging_operation(
                **_read_request(
                    args.request, args.request_sha256, capability_upgrade=is_capability
                ),
                password=bytes(password),
                externally_quiesced=args.externally_quiesced,
            )
        else:
            publication_arguments: dict[str, Any] = {
                "source": args.source,
                "transaction": args.transaction,
                "expected_receipt_sha256": args.ready_sha256,
                "password": bytes(password),
                "externally_quiesced": args.externally_quiesced,
            }
            if args.command == "publish-capabilities":
                result = publish(**publication_arguments, capability_upgrade=True)
            else:
                operation = {
                    "publish": publish,
                    "stage-rollback": stage_rollback,
                    "publish-rollback": publish_rollback,
                }[args.command]
                result = operation(**publication_arguments)
        print(canonical_bytes(result).decode())
        return 0
    except UpgradeError as exception:
        # The body's supervisor reports why its own update did not go in.
        if args.command == "apply-authority-update":
            print(canonical_bytes({"state": "failed", "code": str(exception)}).decode())
            return 1
        print(
            "runtime_upgrade_rejected; retain transaction and keep consumers fenced",
            file=sys.stderr,
        )
        return 1
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        print(
            "runtime_upgrade_rejected; retain transaction and keep consumers fenced",
            file=sys.stderr,
        )
        return 1
    finally:
        password[:] = b"\x00" * len(password)


if __name__ == "__main__":
    raise SystemExit(main())
