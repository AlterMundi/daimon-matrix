"""Owner control of publications to one human conversation resource.

A publication resource is the stable pair (surface_ref, audience) that both
producers of a body publish to: the native visibility controller (its default
route and any owner-signed private sibling pair) and the mailbox echo. During a
destination change the owner pauses every route of the resource, reconciles any
original group on its original journal, and resumes only after a fresh
observation at the writer boundary (AlterMundi/daimon-matrix#629).

- A. The pause is durable in the runtime state root, keyed by the resource and
  bound to a cutover id. It survives restart, socket and generation changes.
  Producers consult it before each fresh send, so a route loaded later is
  paused before it can publish. Nothing pending is dropped or redirected.
- B. One named original group is reconciled while paused, on its original
  journal, with per-part evidence (never attempted, uncertain, proven).
- C. The running body reports, per served view, whether each producer has a
  loaded route for the resource, is explicitly closed, or is unknown. Status is
  computed from the running objects; it never reloads or reads configuration.

Audience, membership, journals and receipt ownership are not changed here.
"""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import json
import os
import re
import sqlite3
import stat
import threading
import time
import uuid
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from daimon_core.canonical import canonical_bytes

PAUSE_SCHEMA: Final = "dm.publication.pause/v1"
STATUS_SCHEMA: Final = "dm.publication.status/v1"
RESUME_SCHEMA: Final = "dm.publication.resume/v1"
RECONCILE_SCHEMA: Final = "dm.publication.reconcile/v1"
VIEW_SCHEMA: Final = "dm.publication.loaded-view/v1"
STORE_NAME: Final = "publication-control.sqlite"
PRODUCER_NATIVE: Final = "native-visibility"
PRODUCER_ECHO: Final = "mailbox-echo"
LOADED: Final = "loaded"
CLOSED: Final = "closed"
UNKNOWN: Final = "unknown"
NEVER_ATTEMPTED: Final = "never-attempted"
UNCERTAIN: Final = "uncertain"
PROVEN: Final = "proven"
MAX_READBACK: Final = 64
MAX_COMPLETION_WINDOW_MS: Final = 60_000

_CUTOVER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}")
_OPERATOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_STORE_SQL: Final = (
    "CREATE TABLE IF NOT EXISTS publication_pause ("
    "resource_sha256 TEXT PRIMARY KEY, resource BLOB NOT NULL, "
    "cutover_id TEXT NOT NULL, operator TEXT NOT NULL, "
    "acquired_at_ms INTEGER NOT NULL)"
)
# Set only around one explicit reconciliation of one named group (B).
_GRANT: contextvars.ContextVar[tuple[str, str] | None] = contextvars.ContextVar(
    "daimon_publication_reconcile_grant", default=None
)


class PublicationControlError(ValueError):
    """Stable sanitized error code; no message content or secret."""


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def publication_resource(value: Any) -> dict[str, Any]:
    """Validate and copy one resource: exactly surface_ref and audience."""
    try:
        if not isinstance(value, Mapping) or set(value) != {"surface_ref", "audience"}:
            raise ValueError
        surface = value["surface_ref"]
        if not isinstance(surface, str) or not 1 <= len(surface) <= 512:
            raise ValueError
        audience = json.loads(json.dumps(value["audience"]))
        if audience is None or len(canonical_bytes(audience)) > 8192:
            raise ValueError
    except (TypeError, ValueError):
        raise PublicationControlError("publication_resource_invalid") from None
    return {"surface_ref": surface, "audience": audience}


def resource_sha256(resource: Mapping[str, Any]) -> str:
    return _digest(publication_resource(resource))


def _same_resource(publication: Any, resource: Mapping[str, Any]) -> bool:
    if not isinstance(publication, Mapping):
        return False
    try:
        return publication_resource(
            {
                "surface_ref": publication.get("surface_ref"),
                "audience": publication.get("audience"),
            }
        ) == publication_resource(resource)
    except PublicationControlError:
        return False


def _cutover(value: Any) -> str:
    if not isinstance(value, str) or _CUTOVER.fullmatch(value) is None:
        raise PublicationControlError("publication_cutover_invalid")
    return value


class PublicationControl:
    """The durable pause and the process-local send accounting of one body."""

    def __init__(self, state_root: Path) -> None:
        self.state_root = Path(state_root)
        self.path = self.state_root / STORE_NAME
        self._lock = threading.Lock()
        # Serializes enqueue of new work with acquire/resume (writer boundary).
        self.boundary = threading.RLock()
        self._inflight: Counter[tuple[str, str]] = Counter()

    # -- durable store ----------------------------------------------------
    def _connect(self, *, create: bool) -> sqlite3.Connection | None:
        if not create and not self.path.exists():
            return None
        if create and not self.path.exists():
            descriptor = os.open(
                self.path,
                os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            os.close(descriptor)
        info = self.path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077
        ):
            raise PublicationControlError("publication_store_not_owner_only")
        database = sqlite3.connect(self.path, isolation_level=None, timeout=5)
        try:
            database.execute(_STORE_SQL)
        except BaseException:
            database.close()
            raise
        return database

    @staticmethod
    def _row(row: Any) -> dict[str, Any] | None:
        if row is None:
            return None
        return {
            "schema": PAUSE_SCHEMA,
            "resource": json.loads(row[0]),
            "cutover_id": row[1],
            "operator": row[2],
            "acquired_at_ms": row[3],
        }

    def held(self, resource: Mapping[str, Any]) -> dict[str, Any] | None:
        key = resource_sha256(resource)
        database = self._connect(create=False)
        if database is None:
            return None
        with contextlib.closing(database):
            return self._row(
                database.execute(
                    "SELECT resource, cutover_id, operator, acquired_at_ms "
                    "FROM publication_pause WHERE resource_sha256=?",
                    (key,),
                ).fetchone()
            )

    def admits(self, resource: Mapping[str, Any]) -> bool:
        """Whether a fresh send to this resource may start now (fail closed)."""
        try:
            held = self.held(resource)
        except Exception:
            return False
        if held is None:
            return True
        return _GRANT.get() == (resource_sha256(resource), held["cutover_id"])

    def acquire(
        self, resource: Mapping[str, Any], cutover_id: str, operator: str
    ) -> dict[str, Any]:
        resource = publication_resource(resource)
        cutover_id = _cutover(cutover_id)
        if not isinstance(operator, str) or _OPERATOR.fullmatch(operator) is None:
            raise PublicationControlError("publication_operator_invalid")
        key = _digest(resource)
        with self.boundary:
            database = self._connect(create=True)
            assert database is not None
            with contextlib.closing(database):
                database.execute("BEGIN IMMEDIATE")
                try:
                    existing = self._row(
                        database.execute(
                            "SELECT resource, cutover_id, operator, acquired_at_ms "
                            "FROM publication_pause WHERE resource_sha256=?",
                            (key,),
                        ).fetchone()
                    )
                    if existing is not None:
                        database.execute("ROLLBACK")
                        if existing["cutover_id"] != cutover_id:
                            raise PublicationControlError("publication_pause_conflict")
                        return {"changed": False, "pause": existing}
                    database.execute(
                        "INSERT INTO publication_pause VALUES (?,?,?,?,?)",
                        (
                            key,
                            canonical_bytes(resource),
                            cutover_id,
                            operator,
                            _now_ms(),
                        ),
                    )
                    database.execute("COMMIT")
                except PublicationControlError:
                    raise
                except BaseException:
                    with contextlib.suppress(sqlite3.Error):
                        database.execute("ROLLBACK")
                    raise
        held = self.held(resource)
        return {"changed": True, "pause": held}

    def _release(self, resource: Mapping[str, Any], cutover_id: str) -> bool:
        database = self._connect(create=False)
        if database is None:
            return False
        with contextlib.closing(database):
            return (
                database.execute(
                    "DELETE FROM publication_pause "
                    "WHERE resource_sha256=? AND cutover_id=?",
                    (resource_sha256(resource), cutover_id),
                ).rowcount
                == 1
            )

    # -- process-local accounting ----------------------------------------
    @contextlib.contextmanager
    def sending(self, resource: Mapping[str, Any], producer: str) -> Iterator[None]:
        key = (resource_sha256(resource), producer)
        with self._lock:
            self._inflight[key] += 1
        try:
            yield
        finally:
            with self._lock:
                self._inflight[key] -= 1
                if not self._inflight[key]:
                    del self._inflight[key]

    def in_flight(self, resource: Mapping[str, Any]) -> dict[str, int]:
        key = resource_sha256(resource)
        with self._lock:
            return {
                producer: count
                for (digest, producer), count in sorted(self._inflight.items())
                if digest == key and count
            }

    @contextlib.contextmanager
    def reconciling(
        self, resource: Mapping[str, Any], cutover_id: str
    ) -> Iterator[None]:
        held = self.held(resource)
        if held is None or held["cutover_id"] != _cutover(cutover_id):
            raise PublicationControlError("publication_pause_required")
        token = _GRANT.set((resource_sha256(resource), cutover_id))
        try:
            yield
        finally:
            _GRANT.reset(token)


# -- one control per state root and the views a process serves -------------
_CONTROLS: dict[str, PublicationControl] = {}
_SERVED: dict[str, dict[str, Any]] = {}
_REGISTRY_LOCK = threading.Lock()


def _root_key(state_root: Path) -> str:
    return str(Path(state_root).resolve())


def control_for(state_root: Path) -> PublicationControl:
    key = _root_key(state_root)
    with _REGISTRY_LOCK:
        control = _CONTROLS.get(key)
        if control is None:
            control = _CONTROLS[key] = PublicationControl(Path(key))
        return control


def view_key(runtime: Any) -> str:
    """`base`, or the loaded application (by digest, else by its socket)."""
    loaded = getattr(runtime.service, "loaded_application", None)
    if loaded is not None:
        return "application:" + str(json.loads(loaded)["application_sha256"])
    if getattr(runtime.service, "messaging", None) is not None:
        return "view:" + Path(runtime.socket_path).name
    return "base"


def attach(runtime: Any) -> PublicationControl:
    """Bind every producer of one composed view to its body's control."""
    control = control_for(runtime.state_root)
    attach_egress = getattr(runtime.egress, "attach_publication_control", None)
    if attach_egress is not None:
        attach_egress(control)
    for channel in _mailbox_channels(runtime):
        channel.publication_control = control
    return control


def register_served(runtime: Any) -> str:
    """Record the view this process now serves; status reads only these."""
    attach(runtime)
    key = view_key(runtime)
    with _REGISTRY_LOCK:
        _SERVED.setdefault(_root_key(runtime.state_root), {})[key] = runtime
    return key


def unregister_served(runtime: Any) -> None:
    key = view_key(runtime)
    with _REGISTRY_LOCK:
        views = _SERVED.get(_root_key(runtime.state_root), {})
        if views.get(key) is runtime:
            del views[key]


def served_views(state_root: Path) -> list[tuple[str, Any]]:
    with _REGISTRY_LOCK:
        return sorted(_SERVED.get(_root_key(state_root), {}).items())


# -- C. effective loaded state ----------------------------------------------
def _code_identity() -> dict[str, Any]:
    from importlib import metadata

    try:
        version = metadata.version("daimon-matrix")
    except metadata.PackageNotFoundError:
        version = None
    package = Path(__file__).resolve().parent
    digest = hashlib.sha256()
    for path in sorted(package.glob("*.py")):
        digest.update(path.name.encode() + b"\0")
        with contextlib.suppress(OSError):
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return {
        "matrix_version": version,
        "package_path": str(package),
        "code_sha256_at_load": digest.hexdigest(),
    }


# Taken once when the body first imports this module: what this process runs.
RELEASE: Final = _code_identity()


def _mailbox_channels(runtime: Any) -> list[Any]:
    from .mailbox import MailboxChannel

    messaging = getattr(runtime.service, "messaging", None)
    channels = getattr(messaging, "channels", None) or {}
    found: list[Any] = []
    for channel in channels.values():
        if isinstance(channel, MailboxChannel) and all(
            channel is not seen for seen in found
        ):
            found.append(channel)
    return found


def _native_producer(egress: Any, resource: Mapping[str, Any]) -> dict[str, Any]:
    from .native_egress import MandatoryEgressController

    if not isinstance(egress, MandatoryEgressController):
        return {"producer": PRODUCER_NATIVE, "state": UNKNOWN, "routes": []}
    routes = egress.publication_routes()
    matching = [
        route for route in routes if _same_resource(route["publication"], resource)
    ]
    unclassified = [
        route
        for route in routes
        if route["socket_path"] is None and route["publication"] is not None
    ]
    state = UNKNOWN if unclassified else LOADED if matching else CLOSED
    binding = egress.loaded_route_binding()
    return {
        "producer": PRODUCER_NATIVE,
        "state": state,
        # Every effective route, including private pair selections; the default
        # transport alone (release_enabled) cannot establish a closed state.
        "routes": matching if state == LOADED else unclassified,
        "other_routes": len(routes) - len(matching) - len(unclassified),
        **binding,
    }


def _echo_producer(channel: Any, resource: Mapping[str, Any]) -> dict[str, Any]:
    echo = channel.echo
    if echo is None:
        return {"producer": PRODUCER_ECHO, "state": CLOSED, "route": None}
    destination = getattr(echo, "destination", None)
    if not isinstance(destination, Mapping):
        return {"producer": PRODUCER_ECHO, "state": UNKNOWN, "route": None}
    route = {
        "socket_path": destination["socket_path"],
        "surface_ref": destination["surface_ref"],
        "audience": destination["audience"],
    }
    if _same_resource(destination, resource):
        return {"producer": PRODUCER_ECHO, "state": LOADED, "route": route}
    return {"producer": PRODUCER_ECHO, "state": CLOSED, "route": None}


def describe_view(
    key: str, runtime: Any, resource: Mapping[str, Any]
) -> dict[str, Any]:
    """Classify each producer of one served view, from its running objects."""
    producers = [_native_producer(runtime.egress, resource)]
    channels = _mailbox_channels(runtime)
    producers.extend(_echo_producer(channel, resource) for channel in channels)
    if not channels:
        producers.append({"producer": PRODUCER_ECHO, "state": CLOSED, "route": None})
    loaded = getattr(runtime.service, "loaded_application", None)
    return {
        "schema": VIEW_SCHEMA,
        "view": key,
        "loaded_application_sha256": (
            None if loaded is None else json.loads(loaded)["application_sha256"]
        ),
        "producers": producers,
        "state": (
            UNKNOWN
            if any(item["state"] == UNKNOWN for item in producers)
            else LOADED
            if any(item["state"] == LOADED for item in producers)
            else CLOSED
        ),
    }


# -- A. status, pause and resume --------------------------------------------
def _obligations(
    views: Sequence[tuple[str, Any]], resource: Mapping[str, Any], since_ms: int | None
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen: list[Any] = []
    for key, runtime in views:
        egress = runtime.egress
        reader = getattr(egress, "publication_obligations", None)
        if reader is not None and all(egress is not other for other in seen):
            seen.append(egress)
            for item in reader(resource, since_ms=since_ms):
                items.append({"view": key, **item})
        for channel in _mailbox_channels(runtime):
            if any(channel.mailbox is other for other in seen):
                continue
            seen.append(channel.mailbox)
            for item in channel.publication_obligations(resource, since_ms=since_ms):
                items.append({"view": key, **item})
    return items


def observe(
    control: PublicationControl,
    views: Sequence[tuple[str, Any]],
    resource: Mapping[str, Any],
) -> dict[str, Any]:
    """Status of one resource across the given views (A and C)."""
    resource = publication_resource(resource)
    pause = control.held(resource)
    since = None if pause is None else pause["acquired_at_ms"]
    obligations = _obligations(views, resource, since)
    in_flight = control.in_flight(resource)
    summary = {
        "pending": sum(1 for item in obligations if item["state"] == "pending"),
        "unresolved": sum(1 for item in obligations if item["state"] == "unresolved"),
        "arrived_while_paused": sum(1 for item in obligations if item["arrived"]),
        "in_flight": sum(in_flight.values()),
    }
    observation = {
        "resource_sha256": _digest(resource),
        "pause": pause,
        "views": [describe_view(key, runtime, resource) for key, runtime in views],
        "obligations": obligations[: MAX_READBACK * 2],
        "obligations_truncated": len(obligations) > MAX_READBACK * 2,
        "in_flight": in_flight,
        "summary": summary,
    }
    return {
        "schema": STATUS_SCHEMA,
        "release": RELEASE,
        "resource": resource,
        **observation,
        # A requested pause is not a drained writer: drained means no send of
        # this resource is in progress in this process.
        "writer": (
            "running"
            if pause is None
            else "drained"
            if summary["in_flight"] == 0
            else "draining"
        ),
        "observation_sha256": _digest(observation),
    }


def pause(
    control: PublicationControl,
    views: Sequence[tuple[str, Any]],
    resource: Mapping[str, Any],
    cutover_id: str,
    operator: str,
) -> dict[str, Any]:
    acquired = control.acquire(resource, cutover_id, operator)
    return {**observe(control, views, resource), "changed": acquired["changed"]}


def resume(
    control: PublicationControl,
    views: Sequence[tuple[str, Any]],
    resource: Mapping[str, Any],
    cutover_id: str,
    expected_observation_sha256: str,
) -> dict[str, Any]:
    """Release only this cutover's pause, and only on a current observation."""
    resource = publication_resource(resource)
    cutover_id = _cutover(cutover_id)
    if (
        not isinstance(expected_observation_sha256, str)
        or _SHA256.fullmatch(expected_observation_sha256) is None
    ):
        raise PublicationControlError("publication_observation_invalid")
    with control.boundary:
        held = control.held(resource)
        if held is None:
            return {"schema": RESUME_SCHEMA, "changed": False, "pause": None}
        if held["cutover_id"] != cutover_id:
            raise PublicationControlError("publication_pause_conflict")
        current = observe(control, views, resource)
        if current["observation_sha256"] != expected_observation_sha256:
            raise PublicationControlError("publication_resume_stale")
        changed = control._release(resource, cutover_id)
    return {"schema": RESUME_SCHEMA, "changed": changed, "pause": None}


# -- B. reconcile one original group ---------------------------------------
def _completion_control(now_ms: int, window_ms: int) -> dict[str, Any]:
    if (
        not isinstance(window_ms, int)
        or isinstance(window_ms, bool)
        or not 0 < window_ms <= MAX_COMPLETION_WINDOW_MS
    ):
        raise PublicationControlError("publication_completion_window_invalid")
    return {
        "schema": "dm.visibility.publication-completion/v1",
        "recovery_id": str(uuid.uuid4()),
        "issued_at_ms": now_ms,
        "expires_at_ms": now_ms + window_ms,
    }


def reconcile(
    control: PublicationControl,
    views: Sequence[tuple[str, Any]],
    resource: Mapping[str, Any],
    cutover_id: str,
    *,
    producer: str,
    group: Mapping[str, Any],
    window_ms: int = MAX_COMPLETION_WINDOW_MS,
) -> dict[str, Any]:
    """Reconcile exactly one named original group while this pause holds.

    Inspects uncertain parts on the original journal, submits only proven
    never-attempted missing parts through the bounded completion protocol,
    finishes confirmations and settles the originating job. No fresh commit,
    carrier, message or general retry is created; every other group stays
    paused. Missing proof is reported as uncertainty.
    """
    resource = publication_resource(resource)
    cutover_id = _cutover(cutover_id)
    held = control.held(resource)
    if held is None or held["cutover_id"] != cutover_id:
        raise PublicationControlError("publication_pause_required")
    if producer == PRODUCER_ECHO:
        owners = [
            channel
            for _key, runtime in views
            for channel in _mailbox_channels(runtime)
            if channel.mailbox.echo_job(str(group.get("send_id"))) is not None
        ]
        if len({id(channel.mailbox) for channel in owners}) != 1:
            raise PublicationControlError("publication_group_ambiguous")
        result = owners[0].reconcile_echo_group(
            resource, group, completion=lambda now: _completion_control(now, window_ms)
        )
    elif producer == PRODUCER_NATIVE:
        egresses: list[Any] = []
        for _key, runtime in views:
            finder = getattr(runtime.egress, "publication_group", None)
            if (
                finder is not None
                and finder(resource, group) is not None
                and all(runtime.egress is not other for other in egresses)
            ):
                egresses.append(runtime.egress)
        if len(egresses) != 1:
            raise PublicationControlError("publication_group_ambiguous")
        with control.reconciling(resource, cutover_id):
            result = egresses[0].reconcile_publication_group(
                resource,
                group,
                completion=lambda now: _completion_control(now, window_ms),
            )
    else:
        raise PublicationControlError("publication_producer_invalid")
    return {
        "schema": RECONCILE_SCHEMA,
        "producer": producer,
        "cutover_id": cutover_id,
        **result,
    }
