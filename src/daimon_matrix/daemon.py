"""Owner-local AF_UNIX host for one Matrix embodiment runtime."""

from __future__ import annotations

import argparse
import fcntl
import http.server
import os
import re
import secrets
import signal
import socket
import socketserver
import stat
import struct
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from pathlib import Path
from typing import Any, Final, Literal, cast

from .authority_delivery import CHAIN_CONTENT_TYPE
from .canonical import canonical_bytes
from .local_api import MAX_FRAME_BYTES, LocalApiError, decode_document, encode_frame
from .messaging_config import (
    _public_identity,
    verify_public_binding,
    verify_visibility_participant,
)
from .native_egress import (
    READER_STARTUP_TIMEOUT_NS,
    VISIBILITY_SCHEMA_VERSION,
    MandatoryEgressController,
    NativeEgressError,
    closed_visibility,
    load_owner_visibility_file,
)
from .peer_transport import (
    MAX_ENVELOPE_BYTES,
    PeerAuthoritySuperseded,
    PeerTransportBusy,
    PeerTransportError,
)
from .routes import (
    MAX_TRANSPORT_BYTES,
    RouteError,
    TransportIngress,
    _AttemptDeadline,
    _DeadlineSocket,
)
from .runtime import (
    HostedRuntime,
    RuntimeError,
    VisibilityFactory,
    VisibilityFactoryContext,
    load_runtime,
)

DEFAULT_TIMEOUT_SECONDS: Final = 5.0
MAX_WORKERS: Final = 8
MAX_IN_FLIGHT: Final = 16
EGRESS_SCAN_SECONDS: Final = 0.25
MESSAGING_HANDLER_SECONDS: Final = 30.0
FaultHook = Callable[[str], None]


class DaemonError(RuntimeError):
    """The local daemon cannot safely acquire or serve its state root."""


# A stable fail-closed reason code: lowercase snake_case, no separators that a
# path, a URL or a key could contain. Anything else is withheld.
_DETAIL_CODE: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def _safe_detail(exception: BaseException) -> str:
    """Name one startup failure without carrying anything out of the process.

    This project's own errors are constructed with a stable code as their whole
    message, so the message is exactly the useful part. A stdlib exception's
    message is not: `OSError` and `KeyError` routinely carry a filesystem path,
    and the daemon runs with custody open. So the type name is always reported and
    the message is reported only when it is provably a code — one lowercase
    snake_case token, which no path, URL, key or password can be.
    """

    kind = type(exception).__name__
    message = str(exception)
    if _DETAIL_CODE.fullmatch(message) is None:
        return kind
    return f"{kind}:{message}"


def _log(code: str, *, detail: str | None = None) -> None:
    record: dict[str, str] = {"schema": "dm.runtime.diagnostic/v1", "code": code}
    if detail is not None:
        record["detail"] = detail
    sys.stderr.buffer.write(canonical_bytes(record) + b"\n")
    sys.stderr.buffer.flush()


def _state_root(path: Path) -> Path:
    root = Path(os.path.abspath(path))
    try:
        info = root.lstat()
    except FileNotFoundError as exception:
        raise DaemonError("state_root_missing") from exception
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) & 0o077
    ):
        raise DaemonError("state_root_not_owner_only")
    return root


def acquire_lock(root: Path) -> int:
    """Acquire one non-blocking writer lock retained for process lifetime."""

    path = root / ".daimon-matrixd.lock"
    if path.is_symlink():
        raise DaemonError("runtime_lock_symlink")
    if path.exists():
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077
        ):
            raise DaemonError("runtime_lock_not_owner_only")
    descriptor = os.open(
        path,
        os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        os.fchmod(descriptor, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _prepare_socket(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if (
        not stat.S_ISSOCK(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) & 0o077
    ):
        raise DaemonError("unsafe_stale_socket")
    path.unlink()


def _peer_is_owner(connection: socket.socket) -> bool:
    if not hasattr(socket, "SO_PEERCRED"):
        return True
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    _pid, uid, _gid = cast(tuple[int, int, int], struct.unpack("3i", raw))
    return uid == os.geteuid()


def _bind_private_socket(listener: socket.socket, path: Path) -> None:
    """Bind privately and publish only after the socket has mode 0600.

    ``bind(path)`` creates a filesystem entry before a following ``chmod`` can
    run.  Publishing a separately bound owner-only socket with ``replace``
    removes that observable permission race, including during daemon restart.
    """

    # Keep the private staging basename no longer than the public default
    # ``matrix.sock``.  AF_UNIX budgets the complete path; a longer hidden
    # basename made an otherwise valid relocated runtime fail only at bind.
    staged = path.with_name(f".s-{secrets.token_urlsafe(6)}")
    if staged.exists() or staged.is_symlink():
        raise DaemonError("socket_staging_collision")
    try:
        listener.bind(str(staged))
        os.chmod(staged, 0o600)
        listener.listen(MAX_IN_FLIGHT)
        os.replace(staged, path)
    except BaseException:
        with suppress(FileNotFoundError):
            staged.unlink()
        raise


def _receive(connection: socket.socket) -> dict[str, object]:
    header = _recv_exact(connection, 4)
    size = int.from_bytes(header, "big")
    if not 1 <= size <= MAX_FRAME_BYTES:
        raise LocalApiError("invalid_frame_size")
    body = _recv_exact(connection, size)
    timeout = connection.gettimeout()
    connection.setblocking(False)
    try:
        if connection.recv(1, socket.MSG_PEEK):
            raise LocalApiError("trailing_frame")
    except BlockingIOError:
        pass
    finally:
        connection.settimeout(timeout)
    return decode_document(body)


def _recv_exact(connection: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = connection.recv(remaining)
        if not chunk:
            raise LocalApiError("truncated_frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def serve_connection(
    runtime: HostedRuntime,
    connection: socket.socket,
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    fault_hook: FaultHook | None = None,
) -> None:
    """Serve one bounded request; unauthenticated failures produce no oracle."""

    connection.settimeout(timeout_seconds)
    try:
        if not _peer_is_owner(connection):
            return
        request = _receive(connection)
        if fault_hook is not None:
            fault_hook("before_dispatch")
        response = runtime.service.handle(request)
        if fault_hook is not None:
            fault_hook("after_dispatch_before_write")
        connection.sendall(encode_frame(response))
    except (LocalApiError, TimeoutError, ConnectionError, OSError):
        return


class _BoundedPeerHTTPServer(http.server.ThreadingHTTPServer):
    """Reject excess connections before allocating their handler threads."""

    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[http.server.BaseHTTPRequestHandler],
    ) -> None:
        self._peer_slots = threading.BoundedSemaphore(MAX_IN_FLIGHT)
        super().__init__(server_address, handler)

    def server_bind(self) -> None:
        # HTTPServer.server_bind calls getfqdn(), which can block indefinitely
        # in macOS reverse DNS even for an explicit loopback/VPN listen address.
        # These authenticated transports do not use a DNS name for routing,
        # identity, or authorization. Bind numerically and retain HTTP metadata.
        socketserver.TCPServer.server_bind(self)
        self.server_name = str(self.server_address[0])
        self.server_port = self.server_address[1]

    def process_request(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: tuple[str, int],
    ) -> None:
        if not self._peer_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._peer_slots.release()
            raise

    def process_request_thread(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: tuple[str, int],
    ) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._peer_slots.release()


class _BoundedMessagingHTTPServer(_BoundedPeerHTTPServer):
    """Drain admitted handlers before releasing the runtime's ownership lock."""

    daemon_threads = False
    block_on_close = True

    def get_request(self) -> tuple[socket.socket, Any]:
        connection, address = super().get_request()
        # Start at acceptance, before allocating a handler or parsing headers.
        deadline = _AttemptDeadline(
            time.monotonic_ns() + int(MESSAGING_HANDLER_SECONDS * 1_000_000_000)
        )
        return cast(socket.socket, _DeadlineSocket(connection, deadline)), address


def create_messaging_http_server(
    listen: tuple[str, int],
    *,
    evidence_ingress: TransportIngress,
    message_ingress: TransportIngress,
) -> http.server.ThreadingHTTPServer:
    """Serve explicitly supplied owner-bound ingresses; never infer enrollment."""
    # Preserve byte-only local adapters; real TransportIngress owns the writer.
    ingresses: dict[str, Any] = {
        "/dm-messaging/v1/evidence": evidence_ingress,
        "/dm-messaging/v1/message": message_ingress,
    }
    message_slots = threading.BoundedSemaphore(MAX_IN_FLIGHT // 2)

    class Handler(http.server.BaseHTTPRequestHandler):
        wbufsize = 0

        def setup(self) -> None:
            super().setup()
            self.owned_socket = cast(_DeadlineSocket, self.connection)
            self.ownership_deadline = self.owned_socket.deadline
            self.connection.settimeout(DEFAULT_TIMEOUT_SECONDS)

        def _respond(self, status: int, body: bytes = b"") -> None:
            with suppress(ConnectionError, OSError):
                self._write_response(status, body)

        def _write_response(self, status: int, body: bytes = b"") -> None:
            self.close_connection = True
            self.send_response_only(status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            if body:
                self.send_header("Content-Type", "application/daimon+jcs")
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()

        def do_POST(self) -> None:
            self.close_connection = True
            ingress = ingresses.get(self.path)
            if ingress is None:
                self._respond(404)
                return
            message = self.path == "/dm-messaging/v1/message"
            if message and not message_slots.acquire(blocking=False):
                self._respond(503)
                return
            try:
                self._handle_post(ingress)
            finally:
                if message:
                    message_slots.release()

        def _handle_post(self, ingress: Any) -> None:
            lengths = self.headers.get_all("Content-Length", failobj=[])
            types = self.headers.get_all("Content-Type", failobj=[])
            if (
                types != ["application/daimon+jcs"]
                or self.headers.get_all("Transfer-Encoding") is not None
                or len(lengths) != 1
                or not lengths[0].isascii()
                or not lengths[0].isdecimal()
                or len(lengths[0]) > 10
            ):
                self._respond(400)
                return
            size = int(lengths[0])
            if not 1 <= size <= MAX_TRANSPORT_BYTES:
                self._respond(400)
                return
            try:
                raw = self.rfile.read(size)
            except (TimeoutError, OSError):
                self._respond(408)
                return
            if len(raw) != size:
                self._respond(400)
                return
            try:
                if isinstance(ingress, TransportIngress):
                    response = ingress.handle_deferred(raw, socket_writer=True)
                else:
                    response = ingress.handle(raw)
            except RouteError as failure:
                self._respond(503 if failure.retryable else 400)
                return
            from .routes import TransportReply

            if isinstance(response, TransportReply):
                write_deadline = self.ownership_deadline.child(DEFAULT_TIMEOUT_SECONDS)
                self.owned_socket.deadline = write_deadline
                try:
                    response.write_to(
                        lambda value: self._write_response(200, value),
                        deadline_ns=write_deadline.deadline_ns,
                    )
                except (ConnectionError, OSError, NativeEgressError):
                    pass  # A partial or blocked write is not a remote observation.
                finally:
                    # One admitted handler retains its technical work even when
                    # expiry/authority/socket failure blocks the actual ACK write.
                    with suppress(Exception):
                        response.complete(
                            deadline_ns=self.ownership_deadline.deadline_ns
                        )
            else:
                self._respond(200, response)

        def log_message(self, format: str, *args: object) -> None:
            return

    return _BoundedMessagingHTTPServer(listen, Handler)


def create_peer_http_server(runtime: HostedRuntime) -> http.server.ThreadingHTTPServer:
    if runtime.peer_dispatcher is None or runtime.peer_listen is None:
        raise DaemonError("peer_transport_not_configured")
    dispatcher = runtime.peer_dispatcher

    class Handler(http.server.BaseHTTPRequestHandler):
        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(DEFAULT_TIMEOUT_SECONDS)

        def _reject(self, status: int) -> None:
            self.send_response_only(status)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()

        def _reject_with_chain(self, chain: bytes) -> None:
            self.send_response_only(400)
            self.send_header("Content-Type", CHAIN_CONTENT_TYPE)
            self.send_header("Content-Length", str(len(chain)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(chain)

        def do_POST(self) -> None:
            if (
                self.path != "/dm-peer/v1"
                or self.headers.get("Content-Type") != "application/vnd.daimon.peer+jcs"
            ):
                self._reject(404)
                return
            try:
                lengths = self.headers.get_all("Content-Length", failobj=[])
                size = int(lengths[0]) if len(lengths) == 1 else 0
            except ValueError:
                size = 0
            if not 1 <= size <= MAX_ENVELOPE_BYTES:
                self._reject(400)
                return
            try:
                raw = self.rfile.read(size)
            except (TimeoutError, OSError):
                return
            if len(raw) != size:
                self._reject(400)
                return
            try:
                response = dispatcher.dispatch(raw)
            except PeerTransportBusy:
                self._reject(503)
                return
            except PeerAuthoritySuperseded as superseded:
                self._reject_with_chain(superseded.chain)
                return
            except PeerTransportError:
                self._reject(400)
                return
            self.send_response_only(200)
            self.send_header("Content-Type", "application/vnd.daimon.peer+jcs")
            self.send_header("Content-Length", str(len(response)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, _format: str, *args: object) -> None:
            return

    return _BoundedPeerHTTPServer(runtime.peer_listen, Handler)


def _enabled_egress_paths(runtime: HostedRuntime) -> set[str]:
    paths: set[str] = set()
    if runtime.service.router is not None:
        paths.add("route-provider-request")
    if runtime.peer_context is not None:
        paths.update(
            {"peer-scope-request", "peer-sync-request", "peer-converse-request"}
        )
    if runtime.peer_dispatcher is not None:
        paths.update(
            {"peer-scope-response", "peer-sync-response", "peer-converse-response"}
        )
    if runtime.messaging_http is not None:
        paths.update({"messaging-evidence-result", "messaging-message-result"})
    messaging = runtime.service.messaging
    if messaging is not None and messaging.deliveries:
        from .mailbox import MailboxChannel, tribe_group
        from .messaging import GroupMessaging

        if all(
            isinstance(delivery, MailboxChannel) and delivery.legacy is None
            for delivery in messaging.deliveries.values()
        ):
            # A rebuilt (v4) tribe application sends only through its mailbox
            # outbox; it releases no native messaging egress.
            return paths
        paths.update({"messaging-evidence-request", "messaging-message-request"})

        if any(
            isinstance(tribe_group(delivery), GroupMessaging)
            for delivery in messaging.deliveries.values()
        ):
            paths.difference_update(
                {"messaging-evidence-request", "messaging-message-request"}
            )
            paths.update({"tribe-message-request", "tribe-receipt-request"})
    return paths


def _run_egress_worker(
    controller: MandatoryEgressController, stop: threading.Event
) -> None:
    """Advance bounded visibility work only; never release native traffic."""

    try:
        while not stop.is_set():
            try:
                result = controller.run_worker_batch(limit=32, include_status=False)
                controller.worker_succeeded()
                delay = 0.01 if result["processed"] == 32 else EGRESS_SCAN_SECONDS
            except (NativeEgressError, OSError, ValueError):
                controller.worker_failed()
                delay = 1.0
            stop.wait(delay)
    finally:
        controller.worker_stopped()


def serve_forever(
    runtime: HostedRuntime,
    *,
    stop: threading.Event | None = None,
    ready_descriptor: int | None = None,
    fault_hook: FaultHook | None = None,
    startup_deadline_ns: int | None = None,
) -> None:
    """Bind only after runtime verification and serve with fixed concurrency."""

    maximum = time.monotonic_ns() + READER_STARTUP_TIMEOUT_NS
    if startup_deadline_ns is None:
        startup_deadline_ns = maximum
    elif type(startup_deadline_ns) is not int:
        raise DaemonError("reader_recovery_deadline_invalid")
    else:
        startup_deadline_ns = min(startup_deadline_ns, maximum)
    if time.monotonic_ns() >= startup_deadline_ns:
        raise DaemonError("reader_journal_deadline_expired")
    stopping = threading.Event() if stop is None else stop
    path = runtime.socket_path
    current_root = runtime.state_root.lstat()
    if (current_root.st_dev, current_root.st_ino) != runtime.state_identity:
        raise DaemonError("state_root_replaced")
    _prepare_socket(path)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    created: tuple[int, int] | None = None
    peer_server: http.server.ThreadingHTTPServer | None = None
    peer_thread: threading.Thread | None = None
    messaging_server: http.server.ThreadingHTTPServer | None = None
    messaging_thread: threading.Thread | None = None
    mailbox_server: http.server.ThreadingHTTPServer | None = None
    mailbox_threads: list[threading.Thread] = []
    egress_thread: threading.Thread | None = None
    try:
        runtime.egress.validate_registry(_enabled_egress_paths(runtime))
        if runtime.service.receiving is not None:
            for group in runtime.service.receiving.channels.values():
                group.initialize_reader_recovery(
                    runtime.service, deadline_ns=startup_deadline_ns
                )
        if time.monotonic_ns() >= startup_deadline_ns:
            raise DaemonError("reader_journal_deadline_expired")
        runtime.egress.worker_started()
        egress_thread = threading.Thread(
            target=_run_egress_worker,
            args=(runtime.egress, stopping),
            name="daimon-matrix-telegram-visibility",
            daemon=True,
        )
        egress_thread.start()
        if runtime.peer_dispatcher is not None:
            peer_server = create_peer_http_server(runtime)
            peer_thread = threading.Thread(
                target=peer_server.serve_forever,
                name="daimon-matrix-peer-http",
                daemon=True,
            )
            peer_thread.start()
        if runtime.messaging_http is not None:
            context = runtime.messaging_http
            messaging_server = create_messaging_http_server(
                context.listen,
                evidence_ingress=context.evidence_ingress,
                message_ingress=context.message_ingress,
            )
            messaging_thread = threading.Thread(
                target=messaging_server.serve_forever,
                name="daimon-matrix-messaging-http",
                daemon=True,
            )
            messaging_thread.start()
        if runtime.mailbox is not None:
            # Signed mail intake and outbox retries for this host's daimon@host.
            mailbox_server, mailbox_threads = runtime.mailbox.start(stopping)
        _bind_private_socket(listener, path)
        info = path.lstat()
        created = (info.st_dev, info.st_ino)
        listener.settimeout(0.25)
        if time.monotonic_ns() >= startup_deadline_ns:
            raise DaemonError("reader_journal_deadline_expired")
        if ready_descriptor is not None:
            os.write(ready_descriptor, b"READY\n")
            os.close(ready_descriptor)
        _log("ready")
        slots = threading.BoundedSemaphore(MAX_IN_FLIGHT)

        def run(connection: socket.socket) -> None:
            try:
                with connection:
                    serve_connection(
                        runtime,
                        connection,
                        fault_hook=fault_hook,
                    )
            finally:
                slots.release()

        with ThreadPoolExecutor(
            max_workers=MAX_WORKERS, thread_name_prefix="daimon-matrixd"
        ) as workers:
            while not stopping.is_set():
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    continue
                if not slots.acquire(blocking=False):
                    connection.close()
                    continue
                workers.submit(run, connection)
    finally:
        stopping.set()
        if mailbox_server is not None:
            mailbox_server.shutdown()
            mailbox_server.server_close()
        for thread in mailbox_threads:
            thread.join(timeout=2)
        if messaging_server is not None:
            # shutdown waits for serve_forever: never call it after start failed.
            if messaging_thread is not None and messaging_thread.ident is not None:
                messaging_server.shutdown()
            messaging_server.server_close()
        if messaging_thread is not None and messaging_thread.ident is not None:
            messaging_thread.join(timeout=2)
        if peer_server is not None:
            peer_server.shutdown()
            peer_server.server_close()
        if peer_thread is not None:
            peer_thread.join(timeout=2)
        if egress_thread is not None:
            if egress_thread.ident is None:
                runtime.egress.worker_stopped()
            else:
                egress_thread.join(timeout=15)
                if egress_thread.is_alive():
                    _log("visibility_worker_stop_degraded")
        listener.close()
        if created is not None:
            try:
                current = path.lstat()
                if (current.st_dev, current.st_ino) == created:
                    path.unlink()
            except FileNotFoundError:
                pass
        _log("stopped")


def _password_reader(descriptor: int) -> Callable[[], bytearray]:
    used = False

    def read() -> bytearray:
        nonlocal used
        if used:
            raise RuntimeError("password_descriptor_reused")
        used = True
        try:
            value = os.read(descriptor, 4097)
        finally:
            os.close(descriptor)
        if not value or len(value) > 4096:
            raise RuntimeError("invalid_password_descriptor")
        return bytearray(value)

    return read


def _visibility_factory(
    installation_path: Path,
    *,
    clock: Callable[[], int],
    catalog_mode: Literal["validate", "migrate"] = "validate",
) -> VisibilityFactory:
    """Bind one installation to the verified runtime bundle and authorities."""

    def factory(context: VisibilityFactoryContext) -> MandatoryEgressController:
        owner_identity = _public_identity(
            context.authority,
            context.origin,
            context.runtime_id,
            context.runtime_label,
            clock(),
        )

        def verify_owner(document: Any, binding: Any) -> None:
            verify_public_binding(
                owner_identity,
                context.signer_public_key,
                document,
                binding,
            )

        def verify_participant(participant: str, document: Any, binding: Any) -> None:
            authority = context.authorities.get(participant)
            if authority is None:
                raise ValueError()
            verify_visibility_participant(
                authority, participant, document, binding, at_ms=clock()
            )

        return load_owner_visibility_file(
            installation_path,
            catalog_mode=catalog_mode,
            expected_application_sha256=context.bundle_sha256,
            verify_owner_binding=verify_owner,
            verify_participant_binding=verify_participant,
            clock=clock,
            presentation_resolver=context.display_identity,
        )

    return factory


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-root", type=Path, required=True)
    parser.add_argument("--bundle", default="runtime.json")
    parser.add_argument("--password-fd", type=int, required=True)
    visibility = parser.add_mutually_exclusive_group(required=True)
    visibility.add_argument("--visibility-installation", type=Path)
    visibility.add_argument(
        "--closed-visibility",
        action="store_true",
        help=(
            "host receive-only, with no external egress path at all, for a body "
            "that has no Telegram mirror of its own"
        ),
    )
    parser.add_argument(
        "--provision-visibility",
        action="store_true",
        help=(
            "install the echo subset into this body's own egress catalogs and exit, "
            "instead of serving; for a freshly activated body with no messaging "
            "application, which no other verb can provision"
        ),
    )
    parser.add_argument(
        "--adopt-owner-visibility",
        action="store_true",
        help=(
            "adopt owner installation authentication in existing closed "
            "catalogs and exit"
        ),
    )
    parser.add_argument("--ready-fd", type=int)
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    qualified_startup: Mapping[str, Any] | None = None,
) -> int:
    args = _parser().parse_args(argv)
    if args.adopt_owner_visibility and (
        args.closed_visibility or args.provision_visibility or args.ready_fd is not None
    ):
        _log("owner_visibility_adoption_never_serves")
        return 2
    if args.provision_visibility and not args.closed_visibility:
        # A body with an owner installation already has a supported provisioning
        # path, `operator_messaging migrate-visibility`, and that verb validates the
        # installation as it goes. Duplicating it here would create a second way to
        # mutate a signed installation's catalogs, so this one is closed-visibility
        # only: a body that has nothing to mirror and therefore no other verb.
        _log("provision_visibility_requires_closed_visibility")
        return 2
    if args.provision_visibility and args.ready_fd is not None:
        _log("provision_visibility_never_serves")
        return 2
    lock_descriptor: int | None = None
    stopping = threading.Event()
    try:
        root = _state_root(args.state_root)
        lock_descriptor = acquire_lock(root)

        def clock() -> int:
            return time.time_ns() // 1_000_000

        if args.closed_visibility:
            # Fail-closed and receive-only: no transport, and migration mode may
            # install schema but never releases. This hosts a body that has
            # nothing to mirror. It is not a way to host a mirrored body without
            # its mirror, because a closed controller has no egress path at all.
            runtime = load_runtime(
                root,
                args.bundle,
                _password_reader(args.password_fd),
                clock=clock,
                egress=closed_visibility(clock=clock, catalog_mode="migrate"),
                qualified_startup=qualified_startup,
            )
        else:
            runtime = load_runtime(
                root,
                args.bundle,
                _password_reader(args.password_fd),
                clock=clock,
                qualified_startup=qualified_startup,
                egress_factory=_visibility_factory(
                    args.visibility_installation,
                    clock=clock,
                    catalog_mode="migrate"
                    if args.adopt_owner_visibility
                    else "validate",
                ),
            )

        if args.adopt_owner_visibility:
            runtime.egress.adopt_closed_visibility_catalogs(
                version=VISIBILITY_SCHEMA_VERSION
            )
            runtime.egress.validate_registered_catalogs()
            _log("owner_visibility_adopted")
            return 0

        if args.provision_visibility:
            # Idempotent, and bounded to the catalogs this body just registered:
            # the same two calls the link ceremony makes, under the same writer
            # lock, before any listener exists. A catalog that is genuinely invalid
            # still fails closed here rather than being repaired.
            runtime.egress.migrate_registered_catalogs(
                version=VISIBILITY_SCHEMA_VERSION
            )
            runtime.egress.validate_registered_catalogs()
            _log("visibility_provisioned")
            return 0

        def request_stop(_number: int, _frame: object) -> None:
            stopping.set()

        signal.signal(signal.SIGTERM, request_stop)
        signal.signal(signal.SIGINT, request_stop)
        serve_forever(runtime, stop=stopping, ready_descriptor=args.ready_fd)
        return 0
    except Exception as exception:
        _log("startup_refused", detail=_safe_detail(exception))
        return 1
    finally:
        if lock_descriptor is not None:
            os.close(lock_descriptor)


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "DaemonError",
    "acquire_lock",
    "create_peer_http_server",
    "main",
    "serve_connection",
    "serve_forever",
]
