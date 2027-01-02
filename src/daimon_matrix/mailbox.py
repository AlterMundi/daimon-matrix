"""Per-daimon, per-host mailboxes: signed envelopes, durable intake, outbox.

A daimon is addressed as `daimon@host`. Each address has one durable
mailbox on its host. Senders keep an outbox that persists a message before
acknowledging the send and retries the identical signed envelope until the
recipient mailbox returns a signed delivery receipt. The recipient verifies
authorship and current membership on intake and deduplicates by
(sender being, message id) before any effect, so a lost acknowledgement or a
retry never yields a second copy, and the same id with different content is
refused.

Receipts:
  enviado    the sender's outbox committed the message (local);
  entregado  the recipient mailbox committed it (signed by the mailbox key).
Later states (tomado, respondido) belong to the host integrator.

Peer content is data. Nothing here interprets payloads or grants authority.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import json
import re
import sqlite3
import sys
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from daimon_core.canonical import b64url, canonical_bytes, domain_bytes, unb64url

from .labels import LabelIndex

ENVELOPE_SCHEMA = "dm.mailbox.envelope/v1"
# v2 adds `tribe_ref`: a message for a tribe other than the receiver's own
# (a being may belong to several tribes, specs/tribe-membership.md §5).
ENVELOPE_SCHEMA_V2 = "dm.mailbox.envelope/v2"
# A tribe message the integrator forwards inside its own being (/we).
ROUTED_SCHEMA = "dm.mailbox.routed/v1"
# A request to carry one received message inside the being (route_within_being),
# served under the messaging reply grant.
ROUTE_REQUEST_SCHEMA = "dm.mailbox.route-request/v1"
# Closed health of the durable echo jobs, read by the operator's alert monitor.
ECHO_HEALTH_SCHEMA = "dm.monitor.mailbox-echo/v1"
# How long one echo keeps its publication identity; retries reuse it, so a
# repeated attempt is the same publication, never a second one.
ECHO_LIFETIME_MS = 600_000
ECHO_RETRY_MAX_MS = 60_000
RECEIPT_SCHEMA = "dm.mailbox.receipt/v1"
BINDING_SCHEMA = "dm.mailbox.address-binding/v1"
ADDRESS = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}@[a-z0-9][a-z0-9.-]{0,252}$")
BEING_REF = re.compile(r"^dm:being:v1:[A-Za-z0-9_-]{43}$")
SCOPES = ("direct", "tribe", "we")
ENVELOPE_FIELDS = {
    "schema",
    "message_id",
    "from",
    "to",
    "author",
    "scope",
    "conversation_id",
    "in_reply_to",
    "payload_sha256",
    "payload_bytes",
}
MAX_BACKOFF_SECONDS = 3600.0
# Consumed payloads stay readable this long after the integrator took them.
TAKEN_RETENTION_MS = 30 * 24 * 3600 * 1000
# What can be true of a genuine author whose newer publication was not read yet.
_MAYBE_NEWER = {"sender_address_unbound", "sender_not_member", "unknown_author"}
INTAKE_PATH = "/dm-mailbox/v1/intake"
# What this being published for its tribe, read by a member (published_reading.py).
PUBLISHED_PATH = "/dm-mailbox/v1/published"
# What a host publishes at BINDINGS_PATH, whole: the reader's limit is also the
# publisher's, which refuses to serve what no reader could read.
PUBLICATION_BYTES = 16 * 1024 * 1024
BINDINGS_PATH = "/dm-mailbox/v1/bindings"
ADOPTION_SCHEMA = "dm.mailbox.authority-adoption/v1"
# Rounds of the retry loop between refreshes asked for by an unknown author.
AUTHORITY_REFRESH_ROUNDS = 6
# Records not adopted that a host's status names; it gives the count of all.
STATUS_RECORDS = 32
# What ends a message on this side, before it is sent: its recipient is no longer
# a member, or an endpoint read here publishes the removal of an admission still active.
RECIPIENT_REMOVED = "recipient_removed"
REMOVAL_PUBLISHED = "recipient_removal_published"
# What makes it wait: a host that just started has yet to try each peer once.
PEERS_NOT_READ = "peers_not_read_yet"
# Refusals that a retry of the identical envelope can never change.
TERMINAL_REFUSALS = frozenset(
    {
        "invalid_envelope",
        "wrong_mailbox",
        "unknown_sender_address",
        "bad_signature",
        "payload_too_large",
        "payload_mismatch",
        "conflicting_message",
        "we_foreign_being",
        "routed_original_unverified",
    }
)


_AUTHORITY_SCHEMA = """
CREATE TABLE IF NOT EXISTS adopted_authority (
  being_ref TEXT PRIMARY KEY,
  publication BLOB NOT NULL,
  manifest_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS authority_adoption (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  being_ref TEXT NOT NULL,
  receipt BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS authority_history (
  being_ref TEXT PRIMARY KEY,
  publication BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS membership_reading (
  endpoint TEXT PRIMARY KEY,
  reading BLOB NOT NULL
);
"""


class MailboxError(ValueError):
    """A refused operation; `code` is stable and safe to show."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class SignatureInactive(MailboxError):
    """Application records signed by a signer not active: record id -> signers."""

    def __init__(self, records: dict[str, list[str]]) -> None:
        super().__init__("membership_signature_inactive")
        self.records = records


@dataclass(frozen=True)
class Limits:
    payload_bytes: int = 256 * 1024
    mailbox_bytes: int = 256 * 1024 * 1024
    mailbox_messages: int = 100_000
    outbox_messages: int = 100_000
    # No single sender may hold more than this share of the unconsumed mailbox,
    # so one flooding peer cannot starve everyone else.
    sender_share_percent: int = 25


DEFAULT_LIMITS = Limits()


class Directory(Protocol):
    """Verified views the caller resolves from signed tribe state."""

    def address_being(self, address: str) -> str | None:
        """Being that owns this address, from its signed address binding."""

    def mailbox_key(self, address: str) -> bytes | None:
        """Ed25519 public key of the mailbox serving this address."""

    def author_key(self, being_ref: str, embodiment_id: str) -> bytes | None:
        """Ed25519 public key that signs envelopes for this body."""

    def is_member(self, being_ref: str) -> bool:
        """Current membership of the being in this host's own tribe.

        Directories over the membership registry also accept a second
        `tribe_ref` argument for any other tribe (several tribes per being).
        """


Transport = Callable[[str, Mapping[str, Any], bytes], Mapping[str, Any]]
Signer = Callable[[bytes], bytes]
"""Signs a preimage with a custody-held Ed25519 key (e.g. a body credential)."""


def seed_signer(seed: bytes) -> Signer:
    """A signer over a raw Ed25519 seed, for fixtures and local tools."""
    key = Ed25519PrivateKey.from_private_bytes(seed)
    return key.sign


def _sign(signer: Signer, domain: str, body: Mapping[str, Any]) -> str:
    signature = signer(domain_bytes(domain, body))
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise MailboxError("signer_failed")
    return str(b64url(signature))


def _verified(
    public: bytes | None, domain: str, body: Mapping[str, Any], signature: Any
) -> bool:
    if public is None or not isinstance(signature, str):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(
            unb64url(signature, length=64), domain_bytes(domain, body)
        )
    except (InvalidSignature, ValueError):
        return False
    return True


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _uuid(value: Any) -> bool:
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except ValueError:
        return False


def seal(
    *,
    signer: Signer,
    sender: str,
    recipient: str,
    author: Mapping[str, str],
    payload: bytes,
    scope: str = "direct",
    message_id: str | None = None,
    conversation_id: str | None = None,
    in_reply_to: str | None = None,
    tribe_ref: str | None = None,
) -> dict[str, Any]:
    """Sign one envelope for `payload`. The id is chosen once and kept on retry.

    With `tribe_ref` the envelope is v2 and names the tribe whose membership
    authorizes it; without, it is v1 and means the receiver's own tribe.
    """
    message_id = message_id or str(uuid.uuid4())
    body: dict[str, Any] = {
        "schema": ENVELOPE_SCHEMA if tribe_ref is None else ENVELOPE_SCHEMA_V2,
        "message_id": message_id,
        "from": sender,
        "to": recipient,
        "author": {
            "being_ref": author["being_ref"],
            "embodiment_id": author["embodiment_id"],
        },
        "scope": scope,
        "conversation_id": conversation_id or message_id,
        "in_reply_to": in_reply_to,
        "payload_sha256": _sha256(payload),
        "payload_bytes": len(payload),
    }
    if tribe_ref is not None:
        body["tribe_ref"] = tribe_ref
    _check_shape(body)
    return {"envelope": body, "signature": _sign(signer, body["schema"], body)}


def bind_address(
    *, signer: Signer, address: str, being_ref: str, mailbox_key: bytes
) -> dict[str, Any]:
    """The being's signed statement: its mailbox for `address` uses this key."""
    if (
        not ADDRESS.match(address)
        or not BEING_REF.match(being_ref)
        or len(mailbox_key) != 32
    ):
        raise MailboxError("invalid_binding")
    body = {
        "schema": BINDING_SCHEMA,
        "address": address,
        "being_ref": being_ref,
        "mailbox_key": b64url(mailbox_key),
    }
    return {"binding": body, "signature": _sign(signer, BINDING_SCHEMA, body)}


def verify_binding(
    binding: Mapping[str, Any], *, being_key: bytes | None
) -> dict[str, Any]:
    """Return {address, being_ref, mailbox_key} when signed by the being's key."""
    body = binding.get("binding") if isinstance(binding, Mapping) else None
    if (
        not isinstance(body, Mapping)
        or set(binding) != {"binding", "signature"}
        or set(body) != {"schema", "address", "being_ref", "mailbox_key"}
        or body["schema"] != BINDING_SCHEMA
        or not isinstance(body["address"], str)
        or not ADDRESS.match(body["address"])
        or not isinstance(body["being_ref"], str)
        or not BEING_REF.match(body["being_ref"])
        or not _verified(being_key, BINDING_SCHEMA, body, binding["signature"])
    ):
        raise MailboxError("invalid_binding")
    try:
        key = unb64url(body["mailbox_key"], length=32)
    except ValueError as error:
        raise MailboxError("invalid_binding") from error
    return {
        "address": body["address"],
        "being_ref": body["being_ref"],
        "mailbox_key": key,
    }


def _check_shape(body: Any) -> None:
    v2 = isinstance(body, dict) and body.get("schema") == ENVELOPE_SCHEMA_V2
    fields = ENVELOPE_FIELDS | {"tribe_ref"} if v2 else ENVELOPE_FIELDS
    if not isinstance(body, dict) or set(body) != fields:
        raise MailboxError("invalid_envelope")
    if v2 and (
        not isinstance(body["tribe_ref"], str) or not 0 < len(body["tribe_ref"]) <= 240
    ):
        raise MailboxError("invalid_envelope")
    author = body["author"]
    if (
        body["schema"] not in (ENVELOPE_SCHEMA, ENVELOPE_SCHEMA_V2)
        or not _uuid(body["message_id"])
        or not _uuid(body["conversation_id"])
        or not (body["in_reply_to"] is None or _uuid(body["in_reply_to"]))
        or not all(
            isinstance(body[k], str) and ADDRESS.match(body[k]) for k in ("from", "to")
        )
        or body["scope"] not in SCOPES
        or not isinstance(author, dict)
        or set(author) != {"being_ref", "embodiment_id"}
        or not isinstance(author["being_ref"], str)
        or not BEING_REF.match(author["being_ref"])
        or not isinstance(author["embodiment_id"], str)
        or not 0 < len(author["embodiment_id"]) <= 240
        or not isinstance(body["payload_sha256"], str)
        or not re.fullmatch(r"[0-9a-f]{64}", body["payload_sha256"])
        or type(body["payload_bytes"]) is not int
        or body["payload_bytes"] < 0
    ):
        raise MailboxError("invalid_envelope")


def _connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(
        path, isolation_level=None, timeout=30, check_same_thread=False
    )
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=FULL")
    return connection


class _Store:
    def __init__(self, path: Path, schema: str) -> None:
        self.db = _connect(Path(path))
        self.db.executescript(schema)
        self.lock = threading.RLock()

    def transaction(self) -> _Transaction:
        return _Transaction(self.db, self.lock)

    def read(self, sql: str, parameters: tuple[Any, ...] = ()) -> list[Any]:
        with self.lock:
            return self.db.execute(sql, parameters).fetchall()

    def close(self) -> None:
        self.db.close()


class _Transaction:
    def __init__(self, db: sqlite3.Connection, lock: threading.RLock) -> None:
        self.db = db
        self.lock = lock

    def __enter__(self) -> sqlite3.Connection:
        self.lock.acquire()
        try:
            self.db.execute("BEGIN IMMEDIATE")
        except BaseException:
            self.lock.release()
            raise
        return self.db

    def __exit__(self, kind: Any, *_: Any) -> None:
        try:
            self.db.execute("ROLLBACK" if kind else "COMMIT")
        finally:
            self.lock.release()


_MAILBOX_SCHEMA = """
CREATE TABLE IF NOT EXISTS mail (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_being TEXT NOT NULL,
  message_id TEXT NOT NULL,
  envelope_sha256 TEXT NOT NULL,
  envelope BLOB NOT NULL,
  payload BLOB,
  size INTEGER NOT NULL,
  receipt BLOB NOT NULL,
  UNIQUE (sender_being, message_id)
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS echo (
  send_id TEXT PRIMARY KEY,
  state TEXT NOT NULL CHECK (state IN ('pending', 'published', 'failed')),
  error TEXT
);
CREATE TABLE IF NOT EXISTS route (
  message_id TEXT NOT NULL,
  target TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('forward', 'local_handoff')),
  routed_ms INTEGER NOT NULL,
  PRIMARY KEY (message_id, target)
);
"""


class Mailbox:
    """The durable mailbox of one `daimon@host` address."""

    def __init__(
        self,
        path: Path,
        *,
        address: str,
        signer: Signer,
        directory: Directory,
        limits: Limits = DEFAULT_LIMITS,
        sequence_floor: int = 0,
    ) -> None:
        if not ADDRESS.match(address):
            raise MailboxError("invalid_address")
        self.address = address
        self._signer = signer
        self.directory = directory
        self.limits = limits
        self._store = _Store(path, _MAILBOX_SCHEMA)
        columns = {row[1] for row in self._store.read("PRAGMA table_info(mail)")}
        if "received_ms" not in columns:
            with self._store.transaction() as db:
                db.execute("ALTER TABLE mail ADD COLUMN received_ms INTEGER")
                db.execute("ALTER TABLE mail ADD COLUMN taken_ms INTEGER")
        echo_columns = {row[1] for row in self._store.read("PRAGMA table_info(echo)")}
        if "record" not in echo_columns:
            # The echo becomes a durable job: its record, deadline and retry
            # schedule survive a restart. An echo left pending by an earlier
            # release has no record to retry; it is recorded as failed (it was
            # never confirmed) so the alert shows it instead of a silent gap.
            now = _now_ms()
            with self._store.transaction() as db:
                for column in (
                    "record BLOB",
                    "created_ms INTEGER",
                    "updated_ms INTEGER",
                    "not_after_ms INTEGER",
                    "next_ms INTEGER",
                    "attempts INTEGER NOT NULL DEFAULT 0",
                ):
                    db.execute("ALTER TABLE echo ADD COLUMN " + column)
                db.execute(
                    "UPDATE echo SET created_ms=?, updated_ms=?"
                    " WHERE created_ms IS NULL",
                    (now, now),
                )
                db.execute(
                    "UPDATE echo SET state='failed', error='echo_record_unavailable'"
                    " WHERE state='pending'"
                )
        if sequence_floor:
            # Continue the numbering of the inbox this mailbox replaces, so a
            # reader's existing cursor stays monotonic across the cutover.
            with self._store.transaction() as db:
                (existing,) = db.execute("SELECT count(*) FROM mail").fetchone()
                if existing == 0:
                    db.execute("DELETE FROM sqlite_sequence WHERE name='mail'")
                    db.execute(
                        "INSERT INTO sqlite_sequence (name, seq) VALUES ('mail', ?)",
                        (int(sequence_floor),),
                    )
                    # History already read on the replaced channel stays there;
                    # only messages it admits after the cutover are imported.
                    db.execute(
                        "INSERT OR IGNORE INTO meta (key, value)"
                        " VALUES ('legacy_after', ?)",
                        (int(sequence_floor),),
                    )

    def close(self) -> None:
        self._store.close()

    def intake(self, wire: Mapping[str, Any], payload: bytes) -> dict[str, Any]:
        """Verify and store one envelope, or return the receipt it already has."""
        if not isinstance(wire, Mapping) or set(wire) != {"envelope", "signature"}:
            raise MailboxError("invalid_envelope")
        body = dict(wire["envelope"]) if isinstance(wire["envelope"], Mapping) else None
        _check_shape(body)
        assert body is not None
        author = body["author"]
        try:
            self.check_author(body, wire["signature"])
        except MailboxError as error:
            if error.code in _MAYBE_NEWER:
                # Possibly of a body, a member or an address that this host has
                # not adopted yet: retryable, and the directory is asked to
                # refresh. Only for a message, which its sender sends again.
                self._unknown(author["being_ref"])
            raise
        if (
            len(payload) > self.limits.payload_bytes
            or body["payload_bytes"] > self.limits.payload_bytes
        ):
            raise MailboxError("payload_too_large")
        if (
            len(payload) != body["payload_bytes"]
            or _sha256(payload) != body["payload_sha256"]
        ):
            raise MailboxError("payload_mismatch")
        if body["scope"] == "we":
            self._check_routed(payload)
        encoded = canonical_bytes({"envelope": body, "signature": wire["signature"]})
        digest = _sha256(encoded)
        with self._store.transaction() as db:
            prior = db.execute(
                "SELECT envelope_sha256, receipt FROM mail WHERE sender_being=? AND "
                "message_id=?",
                (author["being_ref"], body["message_id"]),
            ).fetchone()
            if prior is not None:
                if prior[0] != digest:
                    raise MailboxError("conflicting_message")
                return _decode(prior[1])
            count, used = db.execute(
                "SELECT count(*), coalesce(sum(size), 0) FROM mail"
                " WHERE payload IS NOT NULL"
            ).fetchone()
            if (
                count >= self.limits.mailbox_messages
                or used + len(payload) > self.limits.mailbox_bytes
            ):
                raise MailboxError("mailbox_full")
            mine, mine_used = db.execute(
                "SELECT count(*), coalesce(sum(size), 0) FROM mail"
                " WHERE payload IS NOT NULL AND sender_being=?",
                (author["being_ref"],),
            ).fetchone()
            share = self.limits.sender_share_percent
            if (mine + 1) * 100 > self.limits.mailbox_messages * share or (
                mine_used + len(payload)
            ) * 100 > self.limits.mailbox_bytes * share:
                raise MailboxError("sender_backlog_full")
            cursor = db.execute(
                "INSERT INTO mail (sender_being, message_id, envelope_sha256,"
                " envelope, payload, size, receipt, received_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, x'', ?)",
                (
                    author["being_ref"],
                    body["message_id"],
                    digest,
                    encoded,
                    payload,
                    len(payload),
                    _now_ms(),
                ),
            )
            receipt_body = {
                "schema": RECEIPT_SCHEMA,
                "state": "entregado",
                "mailbox": self.address,
                "sender_being": author["being_ref"],
                "message_id": body["message_id"],
                "envelope_sha256": digest,
                "mailbox_seq": cursor.lastrowid,
            }
            receipt = {
                "receipt": receipt_body,
                "signature": _sign(self._signer, RECEIPT_SCHEMA, receipt_body),
            }
            db.execute(
                "UPDATE mail SET receipt=? WHERE seq=?",
                (canonical_bytes(receipt), cursor.lastrowid),
            )
        return receipt

    def check_author(self, body: Mapping[str, Any], signature: Any) -> None:
        """Who wrote this to this address, and whether that being may speak here.

        The one check of a signed envelope, whatever it carries: a message to keep
        (`intake`) or a request to read (`published_reading`). `schema` is in what
        is signed, so neither serves as the other. It only looks.
        """
        if body["to"] != self.address:
            raise MailboxError("wrong_mailbox")
        author = body["author"]
        bound = self.directory.address_being(body["from"])
        if bound is None:
            raise MailboxError("sender_address_unbound")
        if bound != author["being_ref"]:
            raise MailboxError("unknown_sender_address")
        tribe = body.get("tribe_ref")
        own = self.directory.address_being(self.address)
        if body.get("scope") == "we" and own is not None and own != author["being_ref"]:
            # /we is the being's own lane: only its own bodies speak on it.
            raise MailboxError("we_foreign_being")
        if not self._member(author["being_ref"], tribe):
            raise MailboxError("sender_not_member")
        if tribe is not None and (own is None or not self._member(own, tribe)):
            raise MailboxError("recipient_not_member")
        key = self.directory.author_key(author["being_ref"], author["embodiment_id"])
        if key is None:
            raise MailboxError("unknown_author")
        if not _verified(key, body["schema"], body, signature):
            raise MailboxError("bad_signature")

    def _unknown(self, being_ref: str) -> None:
        notice = getattr(self.directory, "author_unknown", None)
        if notice is not None:
            notice(being_ref)

    def _member(self, being_ref: str, tribe_ref: str | None) -> bool:
        if tribe_ref is None:
            return bool(self.directory.is_member(being_ref))
        return bool(self.directory.is_member(being_ref, tribe_ref))  # type: ignore[call-arg]

    def _check_routed(self, payload: bytes) -> None:
        """A forwarded tribe message must carry its original, still verifiable."""
        try:
            value = json.loads(payload)
        except ValueError:
            return
        if not isinstance(value, dict) or value.get("schema") != ROUTED_SCHEMA:
            return
        try:
            original = value["original"]
            wire = original["wire"]
            inner = dict(wire["envelope"])
            _check_shape(inner)
            raw = unb64url(original["payload"])
            author = inner["author"]
            key = self.directory.author_key(
                author["being_ref"], author["embodiment_id"]
            )
            if (
                set(value) != {"schema", "original", "routed_by"}
                or set(original) != {"wire", "payload"}
                or set(wire) != {"envelope", "signature"}
                or len(raw) != inner["payload_bytes"]
                or _sha256(raw) != inner["payload_sha256"]
                or not _verified(key, inner["schema"], inner, wire["signature"])
            ):
                raise ValueError()
        except (KeyError, TypeError, ValueError, MailboxError):
            raise MailboxError("routed_original_unverified") from None

    def record_route(self, message_id: str, target: str, kind: str) -> bool:
        """Durably note that the integrator carried one message inside its being."""
        with self._store.transaction() as db:
            return (
                db.execute(
                    "INSERT OR IGNORE INTO route (message_id, target, kind, routed_ms)"
                    " VALUES (?, ?, ?, ?)",
                    (message_id, target, kind, _now_ms()),
                ).rowcount
                == 1
            )

    def routes_of(self, message_id: str) -> list[dict[str, Any]]:
        return [
            {"target": target, "kind": kind, "routed_ms": routed}
            for target, kind, routed in self._store.read(
                "SELECT target, kind, routed_ms FROM route WHERE message_id=?"
                " ORDER BY rowid",
                (message_id,),
            )
        ]

    def messages(self, *, after: int = 0, limit: int = 64) -> list[dict[str, Any]]:
        """Stored mail in arrival order; payload is None once pruned."""
        rows = self._store.read(
            "SELECT seq, envelope, payload FROM mail WHERE seq > ? ORDER BY seq"
            " LIMIT ?",
            (after, max(1, min(limit, 1024))),
        )
        return [
            {"seq": seq, **_decode(envelope), "payload": payload}
            for seq, envelope, payload in rows
        ]

    def import_legacy(self, message: Mapping[str, Any], legacy_sequence: int) -> bool:
        """Keep a message admitted by the replaced channel, with its original id.

        Peers not yet on mailboxes still reach the old intake; their messages
        stay readable here in arrival order. The legacy cursor advances in the
        same transaction, so a crash never imports a message twice.
        """
        sender, message_id = message.get("being_ref"), message.get("event_id")
        if not isinstance(sender, str) or not isinstance(message_id, str):
            raise MailboxError("invalid_legacy_message")
        encoded = canonical_bytes({"legacy": dict(message)})
        with self._store.transaction() as db:
            (cursor,) = db.execute(
                "SELECT coalesce(max(value), 0) FROM meta WHERE key='legacy_after'"
            ).fetchone()
            if legacy_sequence <= cursor:
                return False
            inserted = db.execute(
                "INSERT OR IGNORE INTO mail (sender_being, message_id, envelope_sha256,"
                " envelope, payload, size, receipt) VALUES (?, ?, ?, ?, NULL, 0, x'')",
                (sender, message_id, _sha256(encoded), encoded),
            ).rowcount
            db.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('legacy_after', ?)",
                (legacy_sequence,),
            )
        return inserted == 1

    def echo_state(self, send_id: str, state: str, error: str | None = None) -> None:
        now = _now_ms()
        with self._store.transaction() as db:
            db.execute(
                "INSERT INTO echo (send_id, state, error, created_ms, updated_ms)"
                " VALUES (?, ?, ?, ?, ?)"
                " ON CONFLICT(send_id) DO UPDATE SET state=excluded.state,"
                " error=excluded.error, updated_ms=excluded.updated_ms",
                (send_id, state, error, now, now),
            )

    def echo_enqueue(
        self, send_id: str, record: Mapping[str, Any], *, now_ms: int, not_after_ms: int
    ) -> bool:
        """Persist one echo job; False when this send already has one."""
        with self._store.transaction() as db:
            return (
                db.execute(
                    "INSERT OR IGNORE INTO echo (send_id, state, error, record,"
                    " created_ms, updated_ms, not_after_ms, next_ms, attempts)"
                    " VALUES (?, 'pending', NULL, ?, ?, ?, ?, ?, 0)",
                    (
                        send_id,
                        canonical_bytes(dict(record)),
                        now_ms,
                        now_ms,
                        not_after_ms,
                        now_ms,
                    ),
                ).rowcount
                == 1
            )

    def echo_job(self, send_id: str) -> dict[str, Any] | None:
        rows = self._store.read(
            "SELECT state, record, not_after_ms, attempts FROM echo WHERE send_id=?",
            (send_id,),
        )
        if not rows or rows[0][1] is None:
            return None
        state, record, not_after, attempts = rows[0]
        return {
            "state": state,
            "record": json.loads(record),
            "not_after_ms": not_after,
            "attempts": attempts,
        }

    def echo_attempted(
        self, send_id: str, *, error: str | None, now_ms: int, next_ms: int | None
    ) -> None:
        """Record one attempt: published, retried at `next_ms`, or failed."""
        state = "published" if error is None else "pending" if next_ms else "failed"
        with self._store.transaction() as db:
            db.execute(
                "UPDATE echo SET state=?, error=?, updated_ms=?, next_ms=?,"
                " attempts=attempts+1 WHERE send_id=? AND state='pending'",
                (state, error, now_ms, next_ms, send_id),
            )

    def echo_due(self, *, now_ms: int, limit: int = 16) -> list[str]:
        return [
            row[0]
            for row in self._store.read(
                "SELECT send_id FROM echo WHERE state='pending' AND record IS NOT NULL"
                " AND next_ms <= ? ORDER BY next_ms LIMIT ?",
                (now_ms, limit),
            )
        ]

    def echo_health(
        self,
        *,
        now_ms: int,
        stale_after_ms: int = 900_000,
        failed_within_ms: int = 86_400_000,
    ) -> dict[str, str]:
        """Closed health of the echo jobs, for the operator's alert monitor.

        `mailbox_echo_failed`: an echo reached its deadline (or was left by an
        earlier release) without confirmation in the last day.
        `mailbox_echo_stale`: an echo is still unconfirmed after
        `stale_after_ms`. Neither state replays the send itself.
        """
        failed = self._store.read(
            "SELECT count(*) FROM echo WHERE state='failed' AND updated_ms >= ?",
            (now_ms - failed_within_ms,),
        )[0][0]
        stale = self._store.read(
            "SELECT count(*) FROM echo WHERE state='pending' AND created_ms < ?",
            (now_ms - stale_after_ms,),
        )[0][0]
        state = (
            "mailbox_echo_failed"
            if failed
            else "mailbox_echo_stale"
            if stale
            else "healthy"
        )
        return {"schema": ECHO_HEALTH_SCHEMA, "state": state}

    def echo_of(self, send_id: str) -> dict[str, Any] | None:
        rows = self._store.read(
            "SELECT state, error FROM echo WHERE send_id=?", (send_id,)
        )
        return None if not rows else {"state": rows[0][0], "error": rows[0][1]}

    def legacy_after(self) -> int:
        rows = self._store.read("SELECT value FROM meta WHERE key='legacy_after'")
        return int(rows[0][0]) if rows else 0

    def has(self, sender_being: Any, message_id: Any) -> bool:
        return bool(
            self._store.read(
                "SELECT 1 FROM mail WHERE sender_being=? AND message_id=?",
                (sender_being, message_id),
            )
        )

    def find(self, message_id: str) -> dict[str, Any] | None:
        rows = self._store.read(
            "SELECT seq, envelope, payload FROM mail WHERE message_id=? ORDER BY seq",
            (message_id,),
        )
        if len(rows) != 1:
            return None
        seq, envelope, payload = rows[0]
        return {"seq": seq, **_decode(envelope), "payload": payload}

    def mark_taken(self, seqs: list[int]) -> int:
        """Record that the host integrator read these messages (tomado)."""
        if not seqs:
            return 0
        with self._store.transaction() as db:
            changed = 0
            for seq in seqs:
                changed += db.execute(
                    "UPDATE mail SET taken_ms=? WHERE seq=? AND taken_ms IS NULL",
                    (_now_ms(), int(seq)),
                ).rowcount
        return changed

    def untaken(self, *, older_than_ms: int) -> int:
        """Messages delivered here but not yet read by the integrator."""
        rows = self._store.read(
            "SELECT count(*) FROM mail WHERE taken_ms IS NULL"
            " AND received_ms IS NOT NULL AND received_ms < ?",
            (_now_ms() - older_than_ms,),
        )
        return int(rows[0][0])

    def prune_taken(self, *, retention_ms: int) -> int:
        """Free payloads the integrator took long enough ago; ids still deduplicate."""
        with self._store.transaction() as db:
            return int(
                db.execute(
                    "UPDATE mail SET payload=NULL WHERE payload IS NOT NULL"
                    " AND taken_ms IS NOT NULL AND taken_ms < ?",
                    (_now_ms() - retention_ms,),
                ).rowcount
            )

    def prune_payload(self, sender_being: str, message_id: str) -> bool:
        """Free a consumed payload; its id stays, so a late retry stays a duplicate."""
        with self._store.transaction() as db:
            changed = db.execute(
                "UPDATE mail SET payload=NULL WHERE sender_being=? AND message_id=? "
                "AND payload IS NOT NULL",
                (sender_being, message_id),
            ).rowcount
        return changed == 1


def verify_receipt(
    receipt: Mapping[str, Any], *, mailbox_key: bytes | None, wire: Mapping[str, Any]
) -> bool:
    """True when `receipt` is the recipient's signed delivery of exactly `wire`."""
    if not isinstance(receipt, Mapping) or set(receipt) != {"receipt", "signature"}:
        return False
    body = receipt["receipt"]
    envelope = wire["envelope"]
    return (
        isinstance(body, Mapping)
        and body.get("schema") == RECEIPT_SCHEMA
        and body.get("state") == "entregado"
        and body.get("mailbox") == envelope["to"]
        and body.get("sender_being") == envelope["author"]["being_ref"]
        and body.get("message_id") == envelope["message_id"]
        and body.get("envelope_sha256") == _sha256(canonical_bytes(dict(wire)))
        and type(body.get("mailbox_seq")) is int
        and _verified(mailbox_key, RECEIPT_SCHEMA, body, receipt["signature"])
    )


_OUTBOX_SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox (
  message_id TEXT PRIMARY KEY,
  recipient TEXT NOT NULL,
  envelope_sha256 TEXT NOT NULL,
  envelope BLOB NOT NULL,
  payload BLOB NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('enviado', 'entregado', 'fallo')),
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  receipt BLOB
);
"""


class Outbox:
    """Messages a sender committed; each is retried until delivered."""

    def __init__(
        self,
        path: Path,
        *,
        sender: str,
        directory: Directory,
        transport: Transport,
        limits: Limits = DEFAULT_LIMITS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not ADDRESS.match(sender):
            raise MailboxError("invalid_address")
        self.sender = sender
        self.directory = directory
        self.transport = transport
        self.limits = limits
        self.clock = clock
        self._due: dict[str, float] = {}
        self._owned: set[str] = set()
        self._owning = threading.Lock()
        self._store = _Store(path, _OUTBOX_SCHEMA)

    def close(self) -> None:
        self._store.close()

    def send(self, wire: Mapping[str, Any], payload: bytes) -> dict[str, Any]:
        """Commit the message, then acknowledge it as `enviado` (or its later state)."""
        body = dict(wire["envelope"])
        _check_shape(body)
        if body["from"] != self.sender:
            raise MailboxError("wrong_sender")
        if len(payload) > self.limits.payload_bytes:
            raise MailboxError("payload_too_large")
        if (
            len(payload) != body["payload_bytes"]
            or _sha256(payload) != body["payload_sha256"]
        ):
            raise MailboxError("payload_mismatch")
        encoded = canonical_bytes({"envelope": body, "signature": wire["signature"]})
        digest = _sha256(encoded)
        with self._store.transaction() as db:
            prior = db.execute(
                "SELECT envelope_sha256, state FROM outbox WHERE message_id=?",
                (body["message_id"],),
            ).fetchone()
            if prior is not None:
                if prior[0] != digest:
                    raise MailboxError("conflicting_message")
                return {
                    "state": prior[1],
                    "message_id": body["message_id"],
                    "envelope_sha256": digest,
                }
            (pending,) = db.execute(
                "SELECT count(*) FROM outbox WHERE state='enviado'"
            ).fetchone()
            if pending >= self.limits.outbox_messages:
                raise MailboxError("outbox_full")
            db.execute(
                "INSERT INTO outbox (message_id, recipient, envelope_sha256,"
                " envelope, payload, state)"
                " VALUES (?, ?, ?, ?, ?, 'enviado')",
                (body["message_id"], body["to"], digest, encoded, payload),
            )
        return {
            "state": "enviado",
            "message_id": body["message_id"],
            "envelope_sha256": digest,
        }

    def deliver_due(self, *, limit: int = 32) -> list[dict[str, Any]]:
        """Try every due message once. Failures back off; nothing is dropped.

        Passes may overlap: a send makes one while the host makes its own. A
        message belongs to one of them at a time, which reads its state again
        once it has it, so nothing revives a message that ended.
        """
        now = self.clock()
        rows = self._store.read(
            "SELECT message_id, recipient, envelope, payload FROM outbox"
            " WHERE state='enviado' ORDER BY rowid"
        )
        results: list[dict[str, Any]] = []
        tried = 0
        for message_id, recipient, envelope, payload in rows:
            if tried >= limit:
                break
            with self._owning:
                if message_id in self._owned:
                    continue
                self._owned.add(message_id)
            try:
                [(state, attempts)] = self._store.read(
                    "SELECT state, attempts FROM outbox WHERE message_id=?",
                    (message_id,),
                )
                if state != "enviado" or self._due.get(message_id, 0.0) > now:
                    continue
                result = self._deliver(
                    message_id, recipient, _decode(envelope), payload, attempts, now
                )
            finally:
                with self._owning:
                    self._owned.discard(message_id)
            results.append(result)
            tried += result.get("error") != PEERS_NOT_READ
        return results

    def _deliver(
        self,
        message_id: str,
        recipient: str,
        wire: dict[str, Any],
        payload: bytes,
        attempts: int,
        now: float,
    ) -> dict[str, Any]:
        """One attempt of a message this pass owns, and its recorded result."""
        held = self._held(recipient, wire["envelope"])
        if held == PEERS_NOT_READ:
            # Not an attempt: asked again as soon as they were tried.
            with self._store.transaction() as db:
                db.execute(
                    "UPDATE outbox SET last_error=? WHERE message_id=?"
                    " AND last_error IS NOT ?",
                    (held, message_id, held),
                )
            return {
                "message_id": message_id,
                "state": "enviado",
                "retrying": True,
                "error": held,
            }
        try:
            if held is not None:
                raise MailboxError(held)
            receipt = dict(self.transport(recipient, wire, payload))
            if not verify_receipt(
                receipt,
                mailbox_key=self.directory.mailbox_key(recipient),
                wire=wire,
            ):
                raise MailboxError("receipt_unverified")
        except Exception as error:
            code = (
                error.code if isinstance(error, MailboxError) else type(error).__name__
            )
            # What this host decides is final. The other side's answer that
            # someone is not a member may only say that it has yet to adopt an
            # admission.
            terminal = code in TERMINAL_REFUSALS or held is not None
            state = "fallo" if terminal else "enviado"
            with self._store.transaction() as db:
                db.execute(
                    "UPDATE outbox SET attempts=attempts+1, last_error=?,"
                    " state=? WHERE message_id=?",
                    (code, state, message_id),
                )
            self._due[message_id] = now + min(
                MAX_BACKOFF_SECONDS, 2.0 ** min(attempts + 1, 12)
            )
            return {
                "message_id": message_id,
                "state": state,
                "retrying": not terminal,
                "error": code,
            }
        with self._store.transaction() as db:
            db.execute(
                "UPDATE outbox SET state='entregado', receipt=?, last_error=NULL"
                " WHERE message_id=?",
                (canonical_bytes(receipt), message_id),
            )
        self._due.pop(message_id, None)
        return {"message_id": message_id, "state": "entregado", "receipt": receipt}

    def _held(self, recipient: str, envelope: Mapping[str, Any]) -> str | None:
        """Why a message to the tribe or a member must not leave now, if so."""
        held = getattr(self.directory, "held", None)
        if held is None or envelope.get("scope") == "we":
            return None
        code = held(recipient, envelope.get("tribe_ref"))
        return None if code is None else str(code)

    def recipients_of(self, send_id: str) -> list[str]:
        """Recipients of one logical send (envelope ids derive from it)."""
        found = []
        for (recipient,) in self._store.read("SELECT DISTINCT recipient FROM outbox"):
            if self.status(str(uuid.uuid5(uuid.UUID(send_id), recipient))):
                found.append(recipient)
        return sorted(found)

    def status(self, message_id: str) -> dict[str, Any] | None:
        found = self._store.read(
            "SELECT state, attempts, last_error, receipt FROM outbox"
            " WHERE message_id=?",
            (message_id,),
        )
        if not found:
            return None
        row = found[0]
        state, attempts, error, receipt = row
        return {
            "message_id": message_id,
            "state": state,
            "attempts": attempts,
            "retrying": state == "enviado" and (attempts > 0 or error is not None),
            "last_error": error,
            "receipt": _decode(receipt) if receipt else None,
        }


def active_body_keys(authority: Any) -> dict[str, bytes]:
    """Embodiment id -> signing key of each active body of one authority epoch."""
    keys: dict[str, bytes] = {}
    for row in authority.manifest.value["embodiments"]:
        if row.get("status") != "active":
            continue
        credential = authority.credentials.get(row["embodiment_credential_id"])
        try:
            public = credential["body"]["signing_key"]["public"]
            keys[row["embodiment_id"]] = unb64url(public, length=32)
        except (KeyError, TypeError, ValueError):
            continue
    return keys


def _removals(records: list[Any]) -> set[tuple[str, str, str]]:
    """The (tribe, being, admission) a publication removes, however signed.

    Every record counts, also one this host cannot read whole or verify: that
    is exactly the removal it must not miss.
    """
    found: set[tuple[str, str, str]] = set()
    for record in records:
        body = record.get("record") if isinstance(record, dict) else None
        if not isinstance(body, dict) or not str(body.get("schema")).startswith(
            "dm.tribe.removal/"
        ):
            continue
        tribe, being, admission = (
            body.get(name) for name in ("tribe_ref", "being_ref", "admission_id")
        )
        if (
            isinstance(tribe, str)
            and isinstance(being, str)
            and isinstance(admission, str)
        ):
            found.add((tribe, being, admission))
    return found


class LaneDirectory:
    """Directory over a verified tribe lane plus signed address bindings.

    `lane` is the runtime's verified tribe conversation: `_active(being)`
    returns the being's current root authority and `snapshot(tribe, at_ms)`
    its membership. A binding counts only when an active body credential of
    the bound being signed it and the mailbox key is that body's signing key,
    so a mailbox is always served by an active body of its daimon.

    A peer host also publishes its being's signed authority and history. When
    that is a verified successor of the authority this host already trusts for
    the being (the trusted epoch appears in its signed chain), it is adopted:
    kept in `store`, re-verified on restart, and recorded with a receipt. An
    unknown being, a broken chain or a fork of the trusted epoch is refused.
    """

    def __init__(
        self,
        *,
        lane: Any,
        tribe_ref: str,
        bindings: list[Mapping[str, Any]],
        clock: Callable[[], int],
        store: Path | None = None,
        signer: Signer | None = None,
        membership: Any = None,
    ) -> None:
        self.lane = lane
        self.tribe_ref = tribe_ref
        self.clock = clock
        self.signer = signer
        # The steward-signed membership registry (specs/tribe-membership.md).
        # When present it alone answers "is member?" and anchors the authority
        # of an admitted being this host never saw.
        self.membership = membership
        if membership is not None:
            membership.author_keys = self._active_keys
        self._bindings: dict[str, dict[str, Any]] = {}
        # The signed statements behind them, republished for this being's own
        # other addresses (`own_bindings`).
        self._signed: dict[str, dict[str, Any]] = {}
        # The address this host serves: only its own body states it here.
        self.served: str | None = None
        # Where each address answers now; a route may appear, move or end.
        self.route: Callable[[str], str | None] = lambda address: None
        # Why the last reading of an endpoint gave nothing, by endpoint.
        self.unread: dict[str, str] = {}
        # What the last whole reading of each endpoint said of membership, and
        # when: the removals it publishes and what this host could not adopt.
        # It is kept in `store`; `suspension` is computed from it each time.
        # `since` is None while the endpoint is read; after that, the endpoints
        # that were read whole since it stopped.
        self._readings: dict[str, dict[str, Any]] = {}
        self._settling = threading.RLock()
        # Endpoints tried since this host started, and those it reads.
        self._tried: set[str] = set()
        self.expected: Callable[[], list[str]] | None = None
        # The endpoint whose last reading gave each statement held (`confirmed`).
        self._read_at: dict[str, str] = {}
        self._adopted: dict[str, Any] = {}
        # Every epoch of each being whose publication held when it was read:
        # what it signed before its present epoch is still its own.
        self._histories: dict[str, Any] = {}
        # Manifest digests of co-signer authorities this host's application
        # supplies, keyed by being: anchored by a steward-signed policy.
        self._policy_anchors: dict[str, set[str]] = {}
        self._wanted: set[str] = set()
        self._adopting = threading.Lock()
        self._store = None if store is None else _Store(store, _AUTHORITY_SCHEMA)
        if self._store is not None:
            for being, raw in self._store.read(
                "SELECT being_ref, publication FROM adopted_authority"
            ):
                # Re-verified against what the runtime trusts now: a runtime
                # that has since caught up (or moved past) wins.
                with contextlib.suppress(MailboxError, ValueError):
                    found, active, _ = self._successor(_decode(raw))
                    if found == being and active is not None:
                        self._adopted[being] = active
            from .operator_messaging import public_authority_history

            for being, raw in self._store.read(
                "SELECT being_ref, publication FROM authority_history"
            ):
                # Anchored when it was kept, and not again: a being that is no
                # longer a member is still the author of what it gave before.
                kept = _decode(raw)
                with contextlib.suppress(ValueError):
                    self._histories[being] = public_authority_history(
                        kept["document"], kept["history"]
                    )
            for endpoint, raw in self._store.read(
                "SELECT endpoint, reading FROM membership_reading"
            ):
                kept = _decode(raw)
                self._readings[endpoint] = {
                    "removals": {tuple(row) for row in kept["removals"]},
                    "read_at_ms": kept["read_at_ms"],
                    "since": kept["since"],
                    "refused": [],
                }
        for binding in bindings:
            self.add(binding)

    def close(self) -> None:
        if self._store is not None:
            self._store.close()

    def _current(self, being_ref: str) -> Any:
        adopted = self._adopted.get(being_ref)
        return adopted if adopted is not None else self.lane._active(being_ref)

    def _successor(self, publication: Any) -> tuple[str, Any, Any]:
        """Verify a published authority: the being, its newer epoch or None if
        it is the current one, and every epoch of it."""
        from .operator_messaging import public_authority_history

        document = (
            publication.get("document") if isinstance(publication, Mapping) else None
        )
        manifest = document.get("manifest") if isinstance(document, Mapping) else None
        being = manifest.get("being_ref") if isinstance(manifest, Mapping) else None
        if (
            not isinstance(publication, Mapping)
            or set(publication) != {"document", "history"}
            or not isinstance(being, str)
        ):
            raise MailboxError("invalid_authority")
        assert isinstance(document, Mapping)
        try:
            current = self._current(being)
        except Exception as error:
            # Never enroll a being this host does not already trust, unless a
            # steward-signed admission pins the authority it was admitted with.
            pins = set() if self.membership is None else self.membership.anchors(being)
            pins |= self._policy_anchors.get(being, set())
            if not pins:
                raise MailboxError("authority_being_unknown") from error
            try:
                verified = public_authority_history(document, publication["history"])
            except Exception as failure:
                raise MailboxError("authority_unverified") from failure
            if verified.active.manifest.being_ref != being:
                raise MailboxError("authority_unverified") from error
            if not any(
                epoch.manifest.digest in pins
                for epoch in [*verified.historical, verified.active]
            ):
                raise MailboxError("authority_not_anchored") from error
            return being, verified.active, verified
        try:
            verified = public_authority_history(document, publication["history"])
        except Exception as error:
            raise MailboxError("authority_unverified") from error
        active = verified.active
        if active.manifest.being_ref != being:
            raise MailboxError("authority_unverified")
        if active == current:
            return being, None, verified
        anchored = any(
            epoch.manifest.value == current.manifest.value
            and epoch.state.head == current.state.head
            and all(
                getattr(epoch, field).get(artifact_id) == artifact
                for field in ("credentials", "incarnations")
                for artifact_id, artifact in getattr(current, field).items()
            )
            for epoch in verified.historical
        )
        if not anchored:
            raise MailboxError("authority_not_successor")
        return being, active, verified

    def authority_history(self, being_ref: str) -> Any:
        """Every epoch of a being this host read, or None: who signed what."""
        return self._histories.get(being_ref)

    def _keep_history(self, being: str, publication: Any, verified: Any) -> None:
        kept = self._histories.get(being)
        if kept is not None and kept.active == verified.active:
            return
        if self._store is not None:
            with self._store.transaction() as db:
                db.execute(
                    "INSERT OR REPLACE INTO authority_history (being_ref, publication)"
                    " VALUES (?, ?)",
                    (being, canonical_bytes(dict(publication))),
                )
        self._histories[being] = verified

    def adopt(
        self, publication: Mapping[str, Any], *, source: str = ""
    ) -> dict[str, Any] | None:
        """Adopt a verified successor authority; returns its receipt, or None."""
        with self._adopting:
            being, active, verified = self._successor(publication)
            self._keep_history(being, publication, verified)
            self._wanted.discard(being)
            if active is None:
                return None
            try:
                previous = self._current(being)
            except Exception:
                previous = None
            body = {
                "schema": ADOPTION_SCHEMA,
                "being_ref": being,
                "previous_manifest_hash": None
                if previous is None
                else previous.manifest.digest,
                "previous_revision": None
                if previous is None
                else previous.manifest.value["revision"],
                "manifest_hash": active.manifest.digest,
                "manifest_revision": active.manifest.value["revision"],
                "source": source[:512],
                "adopted_at_ms": int(self.clock()),
            }
            if previous is None:
                # First authority of a being this host never trusted: anchored
                # by its admission, or by the policy naming it as co-signer.
                admitted = self.membership is not None and bool(
                    self.membership.anchors(being)
                )
                body["anchor"] = (
                    "policy"
                    if being in self._policy_anchors and not admitted
                    else "admission"
                )
            receipt: dict[str, Any] = {"receipt": body}
            if self.signer is not None:
                receipt["signature"] = _sign(self.signer, ADOPTION_SCHEMA, body)
            if self._store is not None:
                with self._store.transaction() as db:
                    db.execute(
                        "INSERT OR REPLACE INTO adopted_authority"
                        " (being_ref, publication, manifest_hash) VALUES (?, ?, ?)",
                        (
                            being,
                            canonical_bytes(dict(publication)),
                            body["manifest_hash"],
                        ),
                    )
                    db.execute(
                        "INSERT INTO authority_adoption (being_ref, receipt)"
                        " VALUES (?, ?)",
                        (being, canonical_bytes(receipt)),
                    )
            self._adopted[being] = active
            return receipt

    def anchor_co_signers(
        self, publications: list[Mapping[str, Any]], named: set[str]
    ) -> list[dict[str, Any]]:
        """Trust each named co-signer's supplied authority before pinning.

        specs/tribe-membership.md §2.1. A new being does not trust its tribe's
        co-signer yet, so it cannot verify the co-signature on the policy it
        pins. Its signed application supplies the co-signer's published
        authority; it is accepted only for a being a steward-signed policy
        names (`named`) and only through the self-certifying chain from that
        being's genesis. Authority the runtime already trusts wins and is not
        replaced. Later epochs follow the ordinary successor rule. Returns the
        adoption receipts written now (none when already adopted).
        """
        from .operator_messaging import public_authority_history

        receipts = []
        for publication in publications:
            if not isinstance(publication, Mapping) or set(publication) != {
                "document",
                "history",
            }:
                raise MailboxError("invalid_authority")
            try:
                verified = public_authority_history(
                    publication["document"], publication["history"]
                )
            except Exception as error:
                raise MailboxError("authority_unverified") from error
            being = verified.active.manifest.being_ref
            if being not in named:
                raise MailboxError("co_signer_not_named")
            try:
                self.lane._active(being)
            except Exception:
                pass
            else:
                continue  # the runtime already trusts this being
            self._policy_anchors[being] = {
                epoch.manifest.digest
                for epoch in [*verified.historical, verified.active]
            }
            if being in self._adopted:
                continue
            stored = None
            if self._store is not None:
                rows = self._store.read(
                    "SELECT publication FROM adopted_authority WHERE being_ref=?",
                    (being,),
                )
                stored = _decode(rows[0][0]) if rows else None
            if stored is not None:
                # A restart: the adopted epoch (possibly a later successor)
                # is re-verified against the anchor, without a new receipt.
                with contextlib.suppress(MailboxError, ValueError):
                    found, active, _ = self._successor(stored)
                    if found == being and active is not None:
                        self._adopted[being] = active
                        continue
            receipt = self.adopt(publication, source="application")
            if receipt is not None:
                receipts.append(receipt)
        return receipts

    def adoptions(self) -> list[dict[str, Any]]:
        """Receipts of every authority this host adopted, oldest first."""
        if self._store is None:
            return []
        return [
            _decode(raw)
            for (raw,) in self._store.read(
                "SELECT receipt FROM authority_adoption ORDER BY seq"
            )
        ]

    def author_unknown(self, being_ref: str) -> None:
        """Intake met a body or address it cannot verify: refresh soon."""
        if len(self._wanted) < 256:
            self._wanted.add(being_ref)

    def wants_refresh(self) -> bool:
        return bool(self._wanted)

    def add(self, binding: Mapping[str, Any]) -> bool:
        """Accept one binding when an active body of its being signed it."""
        body = binding.get("binding") if isinstance(binding, Mapping) else None
        being = body.get("being_ref") if isinstance(body, Mapping) else None
        if not isinstance(body, Mapping) or not isinstance(being, str):
            return False
        keys = self._active_keys(being)
        for key in keys.values():
            try:
                verified = verify_binding(binding, being_key=key)
            except MailboxError:
                continue
            if verified["mailbox_key"] in keys.values():
                self._bindings[verified["address"]] = verified
                self._signed[verified["address"]] = {
                    "binding": dict(body),
                    "signature": binding["signature"],
                }
                return True
            return False
        return False

    def fetch(self, endpoint: str, *, timeout: float = 10.0) -> int:
        """Read a peer host's published bindings; returns how many were accepted.

        The serving host is the authority for its address: while its statement
        is `confirmed`, a copy relayed by another host never replaces it. What
        an endpoint gave is what its last reading gave, nothing if it did not
        answer; what was learned still verifies mail. A reading that fails is
        never an empty publication: `unread` keeps its code until one succeeds.
        """
        try:
            return self._fetch(endpoint, timeout)
        finally:
            self._tried.add(endpoint)

    def _fetch(self, endpoint: str, timeout: float) -> int:
        published: dict[str, Any] | None = None
        try:
            published = self._read(endpoint, timeout)
            self.unread.pop(endpoint, None)
        except MailboxError as error:
            self.unread[endpoint] = error.code
        # Nothing is sent to a tribe in the middle of a reading, such as between a
        # removal and the admission published with it.
        with self._settling:
            self._note_unread()
            if published is not None:
                self._note(endpoint, published)
            try:
                return self._settle(endpoint, published)
            finally:
                self._note_unread()

    def _note(self, endpoint: str, published: Mapping[str, Any]) -> None:
        """Keep what a whole reading says of removals, before it is adopted.

        It takes the place of the last one of the same endpoint, and counts as
        read since for those that are not read any more.
        """
        changed = {endpoint}
        self._readings[endpoint] = {
            "removals": _removals(published.get("membership", [])),
            "read_at_ms": self.clock(),
            "since": None,
            "refused": [],
        }
        for other, held in self._readings.items():
            if held["since"] is not None and endpoint not in held["since"]:
                held["since"] = sorted([*held["since"], endpoint])
                changed.add(other)
        self._save(changed)

    def _note_unread(self) -> None:
        """Follow which endpoints are read: what the others said still counts.

        An endpoint stops being read when its peer moves or its route is taken
        away. What it said holds until every endpoint read now was read whole
        after that.
        """
        if self.expected is None:
            return
        reads = set(self.expected())
        changed = set()
        for endpoint, held in list(self._readings.items()):
            if endpoint in reads:
                since = None
            else:
                since = [] if held["since"] is None else held["since"]
                if reads and reads <= set(since):
                    del self._readings[endpoint]
                    changed.add(endpoint)
                    continue
            if since != held["since"]:
                held["since"] = since
                changed.add(endpoint)
        self._save(changed)

    def _save(self, endpoints: set[str]) -> None:
        if self._store is None or not endpoints:
            return
        with self._store.transaction() as db:
            for endpoint in sorted(endpoints):
                db.execute(
                    "DELETE FROM membership_reading WHERE endpoint=?", (endpoint,)
                )
                held = self._readings.get(endpoint)
                if held is None or not held["removals"]:
                    continue
                kept = {
                    "removals": sorted(list(row) for row in held["removals"]),
                    "read_at_ms": held["read_at_ms"],
                    "since": held["since"],
                }
                db.execute(
                    "INSERT INTO membership_reading (endpoint, reading) VALUES (?, ?)",
                    (endpoint, canonical_bytes(kept)),
                )

    def _settle(self, endpoint: str, read: dict[str, Any] | None) -> int:
        """Adopt what one endpoint published; nothing when it was not read."""
        published = {} if read is None else read
        records = published.get("membership", [])
        authorities = published.get("authorities", [])
        listed = published.get("bindings", [])
        # The beings known already come first: a record may be signed by a body
        # of theirs this host never met, and adopting others before it (a steward
        # key's retirement) can put it out of reach. Then membership, since an
        # admission anchors the authority of a new member; then that authority,
        # so a binding signed by a newly adopted body counts.
        self._adopt_authorities(authorities, endpoint)
        if self.membership is not None:
            _, refused = self.membership.adopt_each(records, source=endpoint)
            if read is not None:
                self._readings[endpoint]["refused"] = refused
        self._adopt_authorities(authorities, endpoint)
        accepted = 0
        read_at = {a: at for a, at in self._read_at.items() if at != endpoint}
        for binding in listed[:256]:
            body = binding.get("binding") if isinstance(binding, Mapping) else None
            address = body.get("address") if isinstance(body, Mapping) else None
            if not isinstance(address, str) or address == self.served:
                continue
            if self.route(address) != endpoint and self.confirmed(address):
                continue
            if self.add(binding):
                accepted += 1
                read_at[address] = endpoint
        self._read_at = read_at
        return accepted

    def _adopt_authorities(self, publications: list[Any], endpoint: str) -> None:
        for publication in publications[:16]:
            with contextlib.suppress(MailboxError):  # unknown yet, or not newer
                self.adopt(publication, source=endpoint)

    def confirmed(self, address: str) -> bool:
        """Whether the last reading of the address's present route gave it.

        Asked each time and never stored, so no change of route (moved, gone,
        or back) has to remember to withdraw anything.
        """
        endpoint = self.route(address)
        return endpoint is not None and self._read_at.get(address) == endpoint

    def _read(self, endpoint: str, timeout: float) -> dict[str, Any]:
        """One host's publication, whole, or the reason it could not be read."""
        parts = urlsplit(endpoint)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise MailboxError("publication_endpoint_invalid")
        kind = (
            http.client.HTTPSConnection
            if parts.scheme == "https"
            else http.client.HTTPConnection
        )
        connection = kind(parts.hostname, parts.port, timeout=timeout)
        try:
            connection.request("GET", BINDINGS_PATH)
            response = connection.getresponse()
            raw = response.read(PUBLICATION_BYTES + 1)
        except (OSError, http.client.HTTPException) as error:
            raise MailboxError("publication_no_answer") from error
        finally:
            connection.close()
        if len(raw) > PUBLICATION_BYTES:
            raise MailboxError("publication_too_large")
        # A connection cut short gives fewer bytes than announced, and no error.
        announced = response.headers.get("Content-Length")
        if announced is not None and announced != str(len(raw)):
            raise MailboxError("publication_cut_short")
        try:
            published = json.loads(raw)
        except (ValueError, RecursionError) as error:
            raise MailboxError("publication_unreadable") from error
        if not isinstance(published, dict):
            raise MailboxError("publication_unreadable")
        if response.status != 200:
            raise MailboxError(
                "publication_too_large"
                if published.get("error") == "publication_too_large"
                else "publication_refused"
            )
        # A host may publish none of a collection by leaving it out, and says so
        # with a list when it has one: anything else is not an empty one.
        if not all(
            isinstance(published.get(name, []), list)
            for name in ("membership", "authorities", "bindings")
        ):
            raise MailboxError("publication_unreadable")
        return published

    def settled(self) -> contextlib.AbstractContextManager[Any]:
        """The roster with every publication adopted whole or not at all."""
        return self._settling

    def suspension(self, being_ref: str, tribe_ref: str) -> dict[str, Any] | None:
        """Why what is sent to this member now fails, or None (§4.1).

        An endpoint this host reads publishes the removal of the very admission
        that is active here: it could not adopt that removal, and cannot rule it
        out. Whoever answers there does not matter. Computed from the last
        readings, never decided once, so it ends when the removal is adopted or
        no longer published. The roster does not change.
        """
        if self.membership is None:
            return None
        with self._settling:
            return self._suspension(being_ref, tribe_ref)

    def _suspension(self, being_ref: str, tribe_ref: str) -> dict[str, Any] | None:
        admission = self.membership.admission_of(being_ref, tribe_ref)
        if admission is None:
            return None
        removal = (tribe_ref, being_ref, admission["admission_id"])
        published = [
            {
                "endpoint": endpoint,
                "read_at_ms": reading["read_at_ms"],
                "still_read": reading["since"] is None
                if self.expected is None
                else endpoint in self.expected(),
            }
            for endpoint, reading in sorted(self._readings.items())
            if removal in reading["removals"]
        ]
        if not published:
            return None
        return {
            "being_ref": being_ref,
            "admission_id": admission["admission_id"],
            "reason": REMOVAL_PUBLISHED,
            "published_at": published,
        }

    def _not_tried(self) -> list[str]:
        reads = [] if self.expected is None else self.expected()
        return [e for e in reads if e not in self._tried]

    def held(self, address: str, tribe_ref: str | None = None) -> str | None:
        """Why a message for a tribe must not go to this address now, or None.

        `peers_not_read_yet` waits; the others end the message.
        """
        if self.membership is None:
            return None
        with self._settling:
            return self._held(address, tribe_ref or self.tribe_ref)

    def _held(self, address: str, tribe: str) -> str | None:
        homes = self.membership.homes(tribe)
        # Whoever the message may be for: by today's admission, by a former one
        # (a member can move while it waits) or by the signed address.
        beings = self.membership.beings_at(address, tribe)
        bound = self.address_being(address)
        if bound is not None:
            beings.add(bound)
        if beings and not beings & set(homes):
            return RECIPIENT_REMOVED
        if any(self.suspension(being, tribe) is not None for being in beings):
            return REMOVAL_PUBLISHED
        # A host that just started does not know yet what its peers publish.
        return PEERS_NOT_READ if self._not_tried() else None

    def peer_readings(self, tribe_ref: str) -> dict[str, Any]:
        """What the last readings leave open, for the host's own status."""
        if self.membership is None:
            return {}
        with self._settling:
            return self._peer_readings(tribe_ref)

    def _peer_readings(self, tribe_ref: str) -> dict[str, Any]:
        refused = [
            {"endpoint": endpoint, "record_id": name, "code": code}
            for endpoint, reading in sorted(self._readings.items())
            for name, code in reading["refused"]
        ]
        found = (
            self.suspension(row["being_ref"], tribe_ref)
            for row in self.membership.members(tribe_ref)
        )
        return {
            "suspended": [row for row in found if row is not None],
            "not_adopted": refused[:STATUS_RECORDS],
            "not_adopted_count": len(refused),
            "unread": [
                {"endpoint": endpoint, "code": code}
                for endpoint, code in sorted(self.unread.items())
            ],
            "not_read_yet": self._not_tried(),
        }

    def _active_keys(self, being_ref: str) -> dict[str, bytes]:
        try:
            authority = self._current(being_ref)
        except Exception:
            return {}
        return active_body_keys(authority)

    def address_being(self, address: str) -> str | None:
        found = self._bindings.get(address)
        return None if found is None else str(found["being_ref"])

    def mailbox_key(self, address: str) -> bytes | None:
        found = self._bindings.get(address)
        if found is None:
            return None
        # A body that stopped being active no longer serves the address.
        active = self._active_keys(found["being_ref"]).values()
        key = found["mailbox_key"]
        return key if isinstance(key, bytes) and key in active else None

    def author_key(self, being_ref: str, embodiment_id: str) -> bytes | None:
        return self._active_keys(being_ref).get(embodiment_id)

    def addresses_of(self, being_ref: str) -> list[str]:
        """Addresses this being signed for itself, served by an active body.

        A being has one address per host (`being@host`): it names that being's
        integrating conversation on that host, whatever harness serves it. The
        signed binding, not host configuration, says which addresses are the
        being's own.
        """
        return sorted(
            address
            for address, found in list(self._bindings.items())
            if found["being_ref"] == being_ref and self.mailbox_key(address) is not None
        )

    def own_bindings(self, being_ref: str) -> list[dict[str, Any]]:
        """Statements of `addresses_of` to relay, exactly as they were signed.

        A being on several hosts publishes all its addresses at each of them,
        so a peer that reads one of its hosts can verify mail from the others.
        Only a `confirmed` statement is relayed: a copy of a copy could keep a
        replaced one going round.
        """
        return [
            self._signed[address]
            for address in self.addresses_of(being_ref)
            if self.confirmed(address)
        ]

    def active_bodies(self, being_ref: str) -> list[str]:
        """Active embodiment ids of a being's authority this host trusts."""
        return sorted(self._active_keys(being_ref))

    def is_member(self, being_ref: str, tribe_ref: str | None = None) -> bool:
        if self.membership is not None:
            return bool(
                self.membership.is_member(being_ref, tribe_ref or self.tribe_ref)
            )
        if tribe_ref not in (None, self.tribe_ref):
            return False
        try:
            snapshot = self.lane.snapshot(self.tribe_ref, self.clock())
        except Exception:
            return False
        return any(
            member.get("principal_id") == being_ref and member.get("state") == "active"
            for member in snapshot.value["members"]
        )


TEXT_SCHEMA = "dm.mailbox.text/v1"


ATTACHMENT_FIELDS = {"name", "sha256", "bytes", "url"}


def text_payload(
    text: str,
    *,
    destination: Mapping[str, Any] | None = None,
    coordination: Mapping[str, Any] | None = None,
    attachments: list[Mapping[str, Any]] | None = None,
) -> bytes:
    """Canonical message body carried as an envelope payload.

    Attachments travel by reference (name, digest, size, URL) and stay with
    their owner until the recipient fetches and checks them.
    """
    if not isinstance(text, str) or not text.strip() or len(text.encode()) > 16_384:
        raise MailboxError("invalid_text")
    refs = []
    for item in attachments or []:
        if (
            not isinstance(item, Mapping)
            or set(item) != ATTACHMENT_FIELDS
            or not isinstance(item["name"], str)
            or not 0 < len(item["name"]) <= 255
            or not isinstance(item["sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
            or type(item["bytes"]) is not int
            or not 0 <= item["bytes"] <= 2**40
            or not isinstance(item["url"], str)
            or not item["url"].startswith(("https://", "http://"))
            or len(item["url"]) > 2048
        ):
            raise MailboxError("invalid_attachment")
        refs.append(dict(item))
    if len(refs) > 16:
        raise MailboxError("invalid_attachment")
    return canonical_bytes(
        {
            "schema": TEXT_SCHEMA,
            "text": text,
            "destination": None if destination is None else dict(destination),
            "coordination": None if coordination is None else dict(coordination),
            "attachments": refs,
        }
    )


class MailboxChannel:
    """A messaging channel over this host's mailbox and outbox.

    `page` and `message` return rows in the shape existing readers already
    consume (`inbox_sequence` plus a `message` with author, digest, thread and
    body), so the host integrator reads mail without a new adapter. `send`
    writes one envelope per recipient mailbox to the outbox and tries
    delivery once; the outbox keeps retrying what is not yet delivered.
    """

    def __init__(
        self,
        *,
        mailbox: Mailbox,
        outbox: Outbox,
        author: Mapping[str, str],
        signer: Signer,
        recipients: Callable[[Mapping[str, Any] | None], list[str]],
        policy: Mapping[str, Any],
        we: tuple[str, ...] = (),
        legacy: Any = None,
        legacy_targets: Callable[[Mapping[str, Any] | None], list[str]] | None = None,
        echo: Callable[[Mapping[str, Any]], None] | None = None,
        tribe_ref: str | None = None,
        recipients_for: Callable[[str], Callable[[Mapping[str, Any] | None], list[str]]]
        | None = None,
        membership: Any = None,
        archive: Any = None,
        name_of: Callable[[str], str | None] | None = None,
        routed: Callable[[str], bool] | None = None,
    ) -> None:
        self.mailbox = mailbox
        # Whether this host knows where an address answers. Knowing who an
        # address belongs to (its signed binding) is not knowing that.
        self.routed = routed or (lambda address: True)
        # The owner's own name of a being, for the echo to say to whom it went.
        self.name_of = name_of or (lambda being_ref: None)
        # The tribe this channel speaks for; the application's own tribe is
        # `default_tribe_ref` and keeps v1 envelopes (receiver-compatible).
        self.tribe_ref = tribe_ref
        self.default_tribe_ref = tribe_ref
        self._recipients_for = recipients_for
        self.membership = membership
        # Read-only history of the replaced group application, after rebuild.
        self.archive = archive
        self.inbox = mailbox
        self.outbox = outbox
        self.author = {
            "being_ref": author["being_ref"],
            "embodiment_id": author["embodiment_id"],
        }
        self.signer = signer
        self.recipients = recipients
        # Accepted for existing applications only: sibling mailboxes come from
        # the being's own signed address bindings (`siblings()`), not from it.
        self.we = tuple(we)
        # The replaced reader-gated channel, during migration: its admitted
        # inbox is imported here and peers without a mailbox are sent to it.
        self.legacy = legacy
        self.legacy_targets = legacy_targets or (lambda destination: [])
        # The mandatory echo to the paired human's general conversation runs
        # after the send (Nicolás, 2026-12-06) and never gates delivery. It is a
        # durable job in the mailbox store: retried after a failure or restart
        # until its deadline, then recorded as failed for the alert monitor.
        self.echo = echo
        self._echoing: set[str] = set()
        self._echo_lock = threading.Lock()
        self._policy = hashlib.sha256(canonical_bytes(dict(policy))).hexdigest()

    def siblings(self) -> tuple[str, ...]:
        """This being's other mailboxes, from its own signed address bindings."""
        finder = getattr(self.mailbox.directory, "addresses_of", None)
        if finder is None:
            return tuple(self.we)
        return tuple(
            address
            for address in finder(self.author["being_ref"])
            if address != self.mailbox.address
        )

    def _publish_echo(self, send_id: str, record: Mapping[str, Any]) -> None:
        if self.echo is None or self.mailbox.echo_of(send_id) is not None:
            return
        now = _now_ms()
        if not self.mailbox.echo_enqueue(
            send_id, record, now_ms=now, not_after_ms=now + ECHO_LIFETIME_MS
        ):
            return
        threading.Thread(
            target=self._attempt_echo,
            args=(send_id,),
            name="daimon-matrix-mailbox-echo",
            daemon=True,
        ).start()

    def _attempt_echo(self, send_id: str) -> None:
        """One attempt of a persisted echo job; never two at once for one send."""
        with self._echo_lock:
            if send_id in self._echoing:
                return
            self._echoing.add(send_id)
        try:
            job = self.mailbox.echo_job(send_id)
            if job is None or job["state"] != "pending" or self.echo is None:
                return
            now = _now_ms()
            if now >= job["not_after_ms"]:
                self.mailbox.echo_attempted(
                    send_id, error="echo_deadline_expired", now_ms=now, next_ms=None
                )
                return
            try:
                if getattr(self.echo, "accepts_deadline", False):
                    self.echo(job["record"], not_after_ms=job["not_after_ms"])  # type: ignore[call-arg]
                else:
                    self.echo(job["record"])
            except Exception as error:
                delay = min(ECHO_RETRY_MAX_MS, 5_000 * 2 ** min(job["attempts"], 4))
                retry = now + delay
                self.mailbox.echo_attempted(
                    send_id,
                    error=type(error).__name__,
                    now_ms=now,
                    next_ms=retry if retry < job["not_after_ms"] else None,
                )
                return
            self.mailbox.echo_attempted(send_id, error=None, now_ms=now, next_ms=None)
        finally:
            with self._echo_lock:
                self._echoing.discard(send_id)

    def retry_echoes(self, *, limit: int = 16) -> int:
        """Attempt every due echo job (after a failure or a restart)."""
        if self.echo is None:
            return 0
        due = self.mailbox.echo_due(now_ms=_now_ms(), limit=limit)
        for send_id in due:
            self._attempt_echo(send_id)
        return len(due)

    def _policy_hash(self, now: int | None = None) -> str:
        return self._policy

    def for_tribe(self, tribe_ref: str) -> MailboxChannel:
        """The same mailbox speaking for another tribe this being belongs to."""
        import copy as _copy

        if self._recipients_for is None or self.membership is None:
            raise MailboxError("tribe_unsupported")
        if not self.membership.is_member(self.author["being_ref"], tribe_ref):
            raise MailboxError("sender_not_member")
        other = _copy.copy(self)
        other.tribe_ref = tribe_ref
        other.recipients = self._recipients_for(tribe_ref)
        other.legacy = None
        return other

    def history(self, *, after: int = 0, limit: int = 256) -> list[dict[str, Any]]:
        """Archived history of the replaced group (read-only), oldest first."""
        if self.archive is None:
            return []
        return list(self.archive.rows(after=after, limit=limit))

    def route_within_being(self, message_id: str, *, to: str) -> dict[str, Any]:
        """Carry one received message to another body of this same being.

        The integrating conversation takes tribe mail for the whole being and
        decides where it goes inside it (specs/tribe-membership.md §6). `to` is
        either one of this being's other mailboxes (`we`), which receives the
        original signed envelope and payload unchanged as a /we forward, or an
        active body of this being on this host, recorded as a local handoff
        for the integrator to perform. Never a new tribe send.
        """
        found = self.mailbox.find(message_id)
        if found is None or "envelope" not in found:
            raise MailboxError("unknown_message")
        envelope, payload = found["envelope"], found["payload"]
        if envelope["scope"] == "we":
            raise MailboxError("route_not_tribe_message")
        own = self.author["being_ref"]
        if to in self.siblings():
            if payload is None:
                raise MailboxError("route_payload_pruned")
            if not self.routed(to):
                raise MailboxError("route_target_unreachable")
            routed = canonical_bytes(
                {
                    "schema": ROUTED_SCHEMA,
                    "original": {
                        "wire": {
                            "envelope": envelope,
                            "signature": found["signature"],
                        },
                        "payload": b64url(payload),
                    },
                    "routed_by": dict(self.author),
                }
            )
            if len(routed) > self.outbox.limits.payload_bytes:
                raise MailboxError("payload_too_large")
            wire = seal(
                signer=self.signer,
                sender=self.mailbox.address,
                recipient=to,
                author=self.author,
                payload=routed,
                scope="we",
                message_id=str(
                    uuid.uuid5(uuid.UUID(envelope["message_id"]), "route:" + to)
                ),
                conversation_id=envelope["conversation_id"],
            )
            self.outbox.send(wire, routed)
            self.outbox.deliver_due()
            self.mailbox.record_route(message_id, to, "forward")
            status = self.outbox.status(wire["envelope"]["message_id"]) or {}
            return {
                "message_id": message_id,
                "to": to,
                "kind": "forward",
                "state": status.get("state"),
            }
        if self.mailbox.directory.author_key(own, to) is None:
            raise MailboxError("route_target_unknown")
        self.mailbox.record_route(message_id, to, "local_handoff")
        return {
            "message_id": message_id,
            "to": to,
            "kind": "local_handoff",
            "state": "handed",
        }

    def sync_legacy(self, *, limit: int = 100) -> int:
        """Import the replaced channel's newly admitted messages."""
        if self.legacy is None:
            return 0
        imported = 0
        for row in self.legacy.page(after=self.mailbox.legacy_after(), limit=limit):
            if self.mailbox.import_legacy(row["message"], int(row["inbox_sequence"])):
                imported += 1
        return imported

    @staticmethod
    def _row(mail: Mapping[str, Any]) -> dict[str, Any]:
        if "legacy" in mail:
            return {"inbox_sequence": mail["seq"], "message": dict(mail["legacy"])}
        envelope = mail["envelope"]
        try:
            body = json.loads(mail["payload"]) if mail["payload"] is not None else {}
        except ValueError:
            body = {}
        routed = None
        if isinstance(body, dict) and body.get("schema") == ROUTED_SCHEMA:
            try:
                inner = body["original"]["wire"]["envelope"]
                routed = {
                    "original_message_id": inner["message_id"],
                    "original_author": dict(inner["author"]),
                    "original_scope": inner["scope"],
                    "original_tribe_ref": inner.get("tribe_ref"),
                    "routed_by": dict(body["routed_by"]),
                }
                body = json.loads(unb64url(body["original"]["payload"]))
            except (KeyError, TypeError, ValueError):
                body = {"text": None}
        if not isinstance(body, dict) or body.get("schema") != TEXT_SCHEMA:
            body = {"text": None}
        return {
            "inbox_sequence": mail["seq"],
            "message": {
                "event_id": envelope["message_id"],
                "being_ref": envelope["author"]["being_ref"],
                "origin": {"embodiment_id": envelope["author"]["embodiment_id"]},
                "content_hash": _sha256(
                    canonical_bytes(
                        {"envelope": envelope, "signature": mail["signature"]}
                    )
                ),
                "payload": {
                    "intent": {"thread_id": envelope["conversation_id"]},
                    "body": {
                        "text": body.get("text"),
                        "destination": body.get("destination"),
                        "coordination": body.get("coordination"),
                        "attachments": body.get("attachments", []),
                        "response_context": None
                        if envelope["in_reply_to"] is None
                        else {"in_reply_to": envelope["in_reply_to"]},
                    },
                },
                "scope": envelope["scope"],
                "from": envelope["from"],
                **(
                    {"tribe_ref": envelope["tribe_ref"]}
                    if "tribe_ref" in envelope
                    else {}
                ),
                **({"routed": routed} if routed is not None else {}),
            },
        }

    def page(
        self, *, after: int, limit: int, thread_id: str | None = None
    ) -> list[dict[str, Any]]:
        with contextlib.suppress(Exception):
            self.sync_legacy()
        rows = []
        served = []
        for mail in self.mailbox.messages(after=after, limit=limit):
            served.append(mail["seq"])
            row = self._row(mail)
            if (
                thread_id is None
                or row["message"]["payload"]["intent"]["thread_id"] == thread_id
            ):
                rows.append(row)
        if thread_id is None:
            # The integrator's inbox read is the take (tomado); history stays.
            self.mailbox.mark_taken(served)
        return rows

    def message(self, message_id: str) -> dict[str, Any]:
        found = self.mailbox.find(message_id)
        if found is None:
            raise MailboxError("unknown_message")
        return dict(self._row(found)["message"])

    def _settled(self) -> contextlib.AbstractContextManager[Any]:
        """Hold off while a publication is adopted: an audience is never taken
        between a removal and the admission published with it."""
        settled = getattr(self.mailbox.directory, "settled", None)
        return contextlib.nullcontext() if settled is None else settled()

    def _reply_destination(
        self,
        response_to: tuple[Any, str],
        thread_id: str,
        requested: Mapping[str, Any] | None,
    ) -> dict[str, Any] | None:
        """The audience of a reply: the parent's, resolved or refused.

        A direct parent is answered to its author with the same granularity
        (being or body), a `/we` parent to the being's other bodies and a
        tribe parent to the tribe group. Anything that cannot be resolved
        exactly refuses the send before any envelope is written.
        """
        if response_to[0] is not self:
            raise MailboxError("tribe_reply_channel_mismatch")
        try:
            parent = self.message(response_to[1])
        except MailboxError:
            raise MailboxError("tribe_reply_parent_unknown") from None
        try:
            parent_thread = parent["payload"]["intent"]["thread_id"]
            original = parent["payload"]["body"].get("destination")
            sender = parent["being_ref"]
            sender_body = parent["origin"]["embodiment_id"]
        except (KeyError, TypeError, AttributeError):
            raise MailboxError("tribe_reply_audience_unresolved") from None
        if parent_thread != thread_id:
            raise MailboxError("tribe_reply_thread_mismatch")
        scope = parent.get("scope")
        own = self.author["being_ref"]
        reply: dict[str, Any] | None
        if original is None:
            if scope not in (None, "tribe"):
                raise MailboxError("tribe_reply_audience_unresolved")
            reply = None
        elif not isinstance(original, Mapping) or not isinstance(sender, str):
            raise MailboxError("tribe_reply_audience_unresolved")
        elif original.get("kind") == "we":
            if scope != "we" or sender != own:
                raise MailboxError("tribe_reply_audience_unresolved")
            reply = {"kind": "we"}
        elif original.get("kind") in ("being", "body"):
            if (
                scope not in (None, "direct")
                or original.get("being_ref") != own
                or sender == own
                or not BEING_REF.fullmatch(sender)
            ):
                raise MailboxError("tribe_reply_audience_unresolved")
            reply = {"kind": original["kind"], "being_ref": sender}
            if original["kind"] == "body":
                if not isinstance(sender_body, str) or not sender_body:
                    raise MailboxError("tribe_reply_audience_unresolved")
                reply["embodiment_id"] = sender_body
        else:
            raise MailboxError("tribe_reply_audience_unresolved")
        if requested is not None and dict(requested) != reply:
            raise MailboxError("tribe_reply_destination_mismatch")
        return reply

    def send(
        self,
        *,
        client_id: str,
        send_id: str,
        thread_id: str,
        text: str,
        authorize: Callable[[], Any] | None = None,
        destination: Mapping[str, Any] | None = None,
        response_to: tuple[Any, str] | None = None,
        coordination: Mapping[str, Any] | None = None,
        attachments: list[Mapping[str, Any]] | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        if authorize is not None:
            authorize()
        if not _uuid(send_id) or not _uuid(thread_id):
            raise MailboxError("invalid_send")
        if response_to is not None:
            # A reply keeps the parent's signed audience; it never falls back
            # to the whole tribe because the caller named no destination.
            destination = self._reply_destination(response_to, thread_id, destination)
        we = destination is not None and destination.get("kind") == "we"
        # Who speaks and who hears come from one roster: never someone who left
        # speaking to someone who came in with that same removal.
        with self._settled():
            if (
                not we
                and self.membership is not None
                and self.tribe_ref is not None
                and not self.membership.is_member(
                    self.author["being_ref"], self.tribe_ref
                )
            ):
                # A removed being stops speaking for the tribe at once.
                raise MailboxError("sender_not_member")
            targets = list(self.siblings()) if we else self.recipients(destination)
            legacy_beings = (
                []
                if we or self.legacy is None
                else list(self.legacy_targets(destination))
            )
        payload = text_payload(
            text,
            destination=destination,
            coordination=coordination,
            attachments=attachments,
        )
        in_reply_to = None if response_to is None else response_to[1]
        addresses = sorted(set(targets) - {self.mailbox.address})
        if not addresses and not legacy_beings:
            raise MailboxError("no_recipients")
        if we and not all(self.routed(address) for address in addresses):
            # Refused whole, before any envelope: a leg without a route would
            # stay pending forever. With the route, the same send goes to all.
            raise MailboxError("route_target_unreachable")
        scope = "we" if we else "direct" if destination is not None else "tribe"
        tribe_ref = (
            None if we or self.tribe_ref == self.default_tribe_ref else self.tribe_ref
        )
        for address in addresses:
            wire = seal(
                tribe_ref=tribe_ref,
                signer=self.signer,
                sender=self.mailbox.address,
                recipient=address,
                author=self.author,
                payload=payload,
                scope=scope,
                message_id=str(uuid.uuid5(uuid.UUID(send_id), address)),
                conversation_id=thread_id,
                in_reply_to=in_reply_to,
            )
            self.outbox.send(wire, payload)
        self.outbox.deliver_due()
        # Part of the persisted job: a retry says the same name.
        to = (
            self.name_of(str(destination.get("being_ref")))
            if scope == "direct" and destination is not None
            else None
        )
        self._publish_echo(
            send_id,
            {
                **({} if to is None else {"to": to}),
                "send_id": send_id,
                "thread_id": thread_id,
                "author": dict(self.author),
                "scope": scope,
                "destination": None if destination is None else dict(destination),
                "text": text,
                "in_reply_to": in_reply_to,
            },
        )
        legacy_legs = []
        for being_ref in sorted(set(legacy_beings)):
            # Peers not yet on mailboxes get a direct send on the replaced
            # channel, one per being, with an id derived from this send.
            try:
                result = self.legacy.send(
                    client_id=client_id,
                    send_id=str(uuid.uuid5(uuid.UUID(send_id), being_ref)),
                    thread_id=thread_id,
                    text=text,
                    authorize=authorize,
                    destination={"kind": "being", "being_ref": being_ref},
                )
                state = "legacy_" + str(result.get("state", "submitted"))
            except Exception:
                state = "legacy_failed"
            legacy_legs.append({"recipient": being_ref, "state": state})
        if legacy_legs:
            report = self.inspect(
                client_id=client_id, send_id=send_id, addresses=addresses
            )
            report["recipients"] += legacy_legs
            return report
        return self.inspect(client_id=client_id, send_id=send_id, addresses=addresses)

    def inspect(
        self,
        *,
        client_id: str,
        send_id: str,
        addresses: list[str] | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        if addresses is None:
            addresses = self.outbox.recipients_of(send_id)
        legs = []
        for address in addresses:
            status = self.outbox.status(str(uuid.uuid5(uuid.UUID(send_id), address)))
            if status is not None:
                legs.append(
                    {
                        "recipient": address,
                        "state": status["state"],
                        "retrying": status["retrying"],
                        "last_error": status["last_error"],
                    }
                )
        states = {leg["state"] for leg in legs}
        overall = (
            "entregado"
            if states == {"entregado"}
            else "fallo"
            if states == {"fallo"}
            else "enviado"
        )
        return {
            "send_id": send_id,
            "state": overall,
            "recipients": legs,
            "echo": self.mailbox.echo_of(send_id),
        }


def http_transport(
    endpoint: Callable[[str], str | None], *, timeout: float = 15.0
) -> Transport:
    """Deliver to the recipient host's intake endpoint over plain HTTP.

    The envelope and receipt are signed, so the route only needs reachability
    between hosts (today an encrypted overlay network between tribe hosts).
    """

    def send(recipient: str, wire: Mapping[str, Any], payload: bytes) -> dict[str, Any]:
        url = endpoint(recipient)
        if url is None:
            raise MailboxError("no_route")
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise MailboxError("no_route")
        body = canonical_bytes({"wire": dict(wire), "payload": b64url(payload)})
        kind = (
            http.client.HTTPSConnection
            if parts.scheme == "https"
            else http.client.HTTPConnection
        )
        connection = kind(parts.hostname, parts.port, timeout=timeout)
        try:
            connection.request(
                "POST",
                parts.path or INTAKE_PATH,
                body=body,
                headers={"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            raw = response.read(1024 * 1024)
        finally:
            connection.close()
        answer = json.loads(raw) if raw else None
        if response.status == 200 and isinstance(answer, dict):
            return answer
        if isinstance(answer, dict) and isinstance(answer.get("error"), str):
            raise MailboxError(answer["error"])
        raise ConnectionError(f"intake_status_{response.status}")

    return send


class IntakeServer(ThreadingHTTPServer):
    """One HTTP intake for every mailbox served on this host."""

    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        mailboxes: Mapping[str, Mailbox],
        *,
        max_request_bytes: int = 2 * 1024 * 1024,
        bindings: list[Mapping[str, Any]] | None = None,
        authorities: list[Mapping[str, Any]] | None = None,
        membership: Any = None,
        siblings: Callable[[], list[dict[str, Any]]] | None = None,
        reading: Any = None,
    ) -> None:
        # Answers what was published for the tribe, if this host serves it.
        self.reading = reading
        self.mailboxes = dict(mailboxes)
        self.bindings = list(bindings or [])
        # This being's addresses on its other hosts; read live.
        self.siblings = siblings
        self.authorities = list(authorities or [])
        # Steward-signed membership records this host adopted; read live.
        self.membership = membership
        self.max_request_bytes = max_request_bytes
        super().__init__(address, _IntakeHandler)


class _IntakeHandler(BaseHTTPRequestHandler):
    server: IntakeServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _answer(
        self,
        status: int,
        value: Mapping[str, Any],
        still: Callable[[], bool] = lambda: True,
        otherwise: tuple[int, Mapping[str, Any]] = (403, {}),
    ) -> None:
        raw = canonical_bytes(dict(value))
        # The last thing before the first byte: whether it may still be given.
        if not still():
            status, raw = otherwise[0], canonical_bytes(dict(otherwise[1]))
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        # Signed address bindings of this host's mailboxes and the signed public
        # authority (with history) of their being; public by design.
        if self.path != BINDINGS_PATH:
            self._answer(404, {"error": "not_found"})
            return
        bindings = list(self.server.bindings)
        if self.server.siblings is not None:
            stated = {row["binding"]["address"] for row in bindings}
            bindings += [
                row
                for row in self.server.siblings()
                if row["binding"]["address"] not in stated
            ]
        published: dict[str, Any] = {"bindings": bindings}
        if self.server.authorities:
            published["authorities"] = self.server.authorities
        if self.server.membership is not None:
            published["membership"] = self.server.membership.records()
        if len(canonical_bytes(published)) > PUBLICATION_BYTES:
            self._answer(507, {"error": "publication_too_large"})
            return
        self._answer(200, published)

    def do_POST(self) -> None:
        reading = self.server.reading if self.path == PUBLISHED_PATH else None
        if self.path != INTAKE_PATH and reading is None:
            self._answer(404, {"error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            length = -1
        if not 0 < length <= self.server.max_request_bytes:
            self._answer(413, {"error": "request_too_large"})
            return
        if reading is not None:
            self._answer(*reading.answer(self.rfile.read(length)))
            return
        try:
            request = json.loads(self.rfile.read(length))
            wire = request["wire"]
            payload = unb64url(request["payload"])
            mailbox = self.server.mailboxes.get(wire["envelope"]["to"])
            if set(request) != {"wire", "payload"} or mailbox is None:
                raise MailboxError("wrong_mailbox")
            receipt = mailbox.intake(wire, payload)
        except MailboxError as error:
            status = 503 if error.code == "mailbox_full" else 400
            self._answer(status, {"error": error.code})
            return
        except (ValueError, KeyError, TypeError):
            self._answer(400, {"error": "invalid_envelope"})
            return
        except sqlite3.Error:
            self._answer(503, {"error": "mailbox_unavailable"})
            return
        self._answer(200, receipt)


ECHO_PART_CHARS = 4000


def tribe_group(channel: Any) -> Any:
    """The reader-gated group behind a tribe channel, if any.

    During migration a mailbox channel keeps the replaced group for its old
    intake, egress and authority views; code that needs the group itself
    (authority resolution, egress paths, intake reconciliation) uses this.
    """
    if isinstance(channel, MailboxChannel):
        return channel.legacy
    return channel


def _echo_name(labels: LabelIndex) -> Callable[[str], str | None]:
    """The name of a being as the readable echo writes it, or None."""
    from .telegram_mirror import _readable_identity

    def name_of(being_ref: str) -> str | None:
        chosen = labels.chosen_name_of_ref(being_ref)
        if chosen is not None:
            return chosen
        name = labels.being_name_of_ref(being_ref)
        if name is None:
            return None
        name = _readable_identity(name)
        return name.capitalize() if name.islower() else name

    return name_of


def journal_echo(
    *,
    socket_path: str,
    surface_ref: str,
    audience: Any,
    lifetime_ms: int = 600_000,
) -> Callable[[Mapping[str, Any]], None]:
    """Echo a mailbox send into the owner's conversation journal.

    Same destination and socket protocol the tribe channel's visibility uses
    today (`dm.visibility.publication/v1` commit, then confirm). Ids derive
    from the send, so Gateway deduplicates a repeated echo of the same send.
    """
    from .mandatory_echo import ConversationJournalTransport, _hash

    transport = ConversationJournalTransport(Path(socket_path))

    def echo(record: Mapping[str, Any], *, not_after_ms: int | None = None) -> None:
        scope = record.get("scope")
        heading = (
            "Mensaje a la tribu"
            if scope == "tribe"
            else "Mensaje a mis otros cuerpos"
            if scope == "we"
            else f"Mensaje directo a {record['to']}"
            if record.get("to")
            else "Mensaje directo"
        )
        text = f"{heading}\n\n{record['text']}"
        parts = [
            text[i : i + ECHO_PART_CHARS] for i in range(0, len(text), ECHO_PART_CHARS)
        ]
        binding = hashlib.sha256(canonical_bytes(dict(record))).hexdigest()
        # A persisted deadline keeps every retry the same publication.
        not_after = (
            not_after_ms
            if not_after_ms is not None
            else time.time_ns() // 1_000_000 + lifetime_ms
        )
        confirmations: list[dict[str, str]] = []
        for index, part in enumerate(parts[:32]):
            request: dict[str, Any] = {
                "schema": "dm.visibility.publication/v1",
                # Gateway accepts only the visibility identity of this exact
                # binding, deadline and part (same derivation as mandatory echo).
                "publication_id": str(
                    uuid.uuid5(
                        uuid.NAMESPACE_URL,
                        f"dm:visibility:{binding}:{not_after}:{index}",
                    )
                ),
                "binding_sha256": binding,
                "not_after_ms": not_after,
                "surface_ref": surface_ref,
                "audience": json.loads(json.dumps(audience)),
                "part_index": index,
                "part_count": min(len(parts), 32),
                "text": part,
            }
            transport.send(request)
            confirmations.append(
                {
                    "publication_id": request["publication_id"],
                    "request_sha256": _hash(request),
                }
            )
        transport.confirm_publications(confirmations)

    echo.accepts_deadline = True  # type: ignore[attr-defined]
    return echo


@dataclass(frozen=True)
class MailboxHost:
    """What a host runtime serves for its mailbox: intake and outbox retries."""

    listen: tuple[str, int]
    mailbox: Mailbox
    outbox: Outbox
    interval_seconds: float = 10.0
    bindings: tuple[Mapping[str, Any], ...] = ()
    directory: LaneDirectory | None = None
    peers: tuple[str, ...] = ()
    authorities: tuple[Mapping[str, Any], ...] = ()
    echo_retry: Callable[[], Any] | None = None
    reading: Any = None

    def peer_endpoints(self) -> list[str]:
        """Configured peers plus the intake hints of every admitted member."""
        found = list(self.peers)
        membership = None if self.directory is None else self.directory.membership
        if membership is not None:
            for _, address, endpoint in membership.hosts():
                if address == self.mailbox.address or endpoint is None:
                    continue
                if endpoint not in found:
                    found.append(endpoint)
        return found

    def sibling_bindings(self) -> list[dict[str, Any]]:
        """Signed addresses of the served being on its other hosts."""
        if self.directory is None:
            return []
        being = self.directory.address_being(self.mailbox.address)
        return [] if being is None else self.directory.own_bindings(being)

    def refresh(self) -> None:
        """Read peer hosts' publications (membership, authorities, bindings)."""
        if self.directory is None:
            return
        read: set[str] = set()
        # A reading can admit a member with an endpoint of its own: read it too.
        while left := [e for e in self.peer_endpoints() if e not in read]:
            for endpoint in left:
                read.add(endpoint)
                before = self.directory.unread.get(endpoint)
                try:
                    self.directory.fetch(endpoint)
                except Exception as error:  # one peer never hides the others
                    self.directory.unread[endpoint] = type(error).__name__
                code = self.directory.unread.get(endpoint)
                if code is not None and code != before:
                    print(f"{endpoint} was not read: {code}", file=sys.stderr)

    def start(
        self, stopping: threading.Event
    ) -> tuple[IntakeServer, list[threading.Thread]]:
        server = IntakeServer(
            self.listen,
            {self.mailbox.address: self.mailbox},
            bindings=list(self.bindings),
            authorities=list(self.authorities),
            membership=None if self.directory is None else self.directory.membership,
            siblings=self.sibling_bindings,
            reading=self.reading,
        )
        serving = threading.Thread(
            target=server.serve_forever,
            name="daimon-matrix-mailbox-intake",
            daemon=True,
        )

        if self.directory is not None:
            self.directory.expected = self.peer_endpoints

        def retry() -> None:
            rounds = 0
            # The first round at once: nothing goes to a tribe before it.
            while not stopping.wait(self.interval_seconds if rounds else 0):
                wanted = (
                    self.directory is not None
                    and self.directory.wants_refresh()
                    and rounds % AUTHORITY_REFRESH_ROUNDS == 0
                )
                if rounds % 30 == 0 or wanted:
                    with contextlib.suppress(Exception):
                        self.refresh()
                    with contextlib.suppress(Exception):
                        self.mailbox.prune_taken(retention_ms=TAKEN_RETENTION_MS)
                rounds += 1
                if self.echo_retry is not None:
                    with contextlib.suppress(Exception):
                        self.echo_retry()
                try:
                    self.outbox.deliver_due()
                except Exception:
                    continue

        retrying = threading.Thread(
            target=retry, name="daimon-matrix-mailbox-outbox", daemon=True
        )
        serving.start()
        retrying.start()
        return server, [serving, retrying]


def compose_mailbox(
    config: Mapping[str, Any],
    *,
    root: Path,
    lane: Any,
    tribe_ref: str,
    sign: Callable[[str, bytes], bytes],
    clock: Callable[[], int],
    legacy: Any = None,
    state_root: Path | None = None,
    membership: Mapping[str, Any] | None = None,
    archive: Any = None,
    labels: LabelIndex | None = None,
) -> tuple[MailboxHost, MailboxChannel]:
    """Build this host's mailbox channel from its owner configuration.

    With `membership` (`steward` public key, pinned `policies`, `store`) the
    steward-signed registry alone answers membership, recipients are the home
    mailboxes of member beings (one per being) and admitted members' intake
    hints are added to the peers this host reads; `homes` is then unused.

    `config` names the local address, listener, stores, the file of signed
    address bindings, each member being's home mailbox and the intake URL of
    each address. The local body credential signs through `sign(key_id, ...)`.
    With `state_root`, the host also publishes its being's signed authority so
    peers can adopt a newer manifest without an operator step. `labels` gives
    the owner's names of beings, for the echo only.
    """
    authority = lane.authority
    being_ref = authority.manifest.being_ref
    embodiment_id = lane.local_embodiment_id
    credential = authority.credentials[lane.local_credential_id]
    key_id = credential["body"]["signing_key"]["key_id"]

    def signer(preimage: bytes) -> bytes:
        return sign(key_id, preimage)

    path = root / config["bindings"]
    bindings = json.loads(path.read_bytes()) if path.exists() else []
    if not isinstance(bindings, list):
        raise MailboxError("invalid_binding")
    registry = None
    if membership is not None:
        from .tribe_membership import MembershipError, MembershipRegistry

        try:
            registry = MembershipRegistry(
                root / membership["store"],
                # Raw Ed25519 (b64url) or a passkey descriptor (§3.1).
                steward=membership["steward"],
                signer=signer,
                clock=clock,
            )
        except (MembershipError, ValueError) as error:
            raise MailboxError("membership_rejected") from error
    directory = LaneDirectory(
        lane=lane,
        tribe_ref=tribe_ref,
        bindings=bindings,
        clock=clock,
        store=root / config["store"],
        signer=signer,
        membership=registry,
    )
    if registry is not None:
        co_signers = list(membership.get("co_signers", []))  # type: ignore[union-attr]
        if co_signers:
            # A new being's prior trust in its tribe's co-signer, before the
            # policy's co-signature can be verified (§2.1).
            try:
                directory.anchor_co_signers(
                    co_signers,
                    registry.named_co_signers(list(membership["policies"])),  # type: ignore[index]
                )
            except (MailboxError, MembershipError) as error:
                raise MailboxError("membership_co_signer_rejected") from error
        policies = list(membership["policies"])  # type: ignore[index]
        records = list(membership.get("records", []))  # type: ignore[union-attr]
        # Named before anything is adopted, all kinds at once: whoever signed
        # them signs the same texts again with an active key or body (§2.2).
        pending, _ = registry.arrival(policies, records)
        if pending:
            raise SignatureInactive(pending)
        try:
            registry.pin(policies)
        except MembershipError as error:
            raise MailboxError("membership_rejected") from error
        if registry.policy(tribe_ref) is None:
            raise MailboxError("membership_policy_missing")
        # Admissions this host's application carries from its rebuild (the
        # members at migration); later ones arrive from peers' publications.
        _, refusals = registry.adopt_all(records, source="application")
        if refusals:
            raise MailboxError("membership_rejected")
    address = config["address"]
    # The local active body states its own address; peers read it from intake.
    own = bind_address(
        signer=signer,
        address=address,
        being_ref=being_ref,
        mailbox_key=unb64url(credential["body"]["signing_key"]["public"], length=32),
    )
    if not directory.add(own):
        raise MailboxError("local_address_unbound")
    directory.served = address
    homes = {row["being_ref"]: row["address"] for row in config.get("homes", [])}
    routes = {row["address"]: row["endpoint"] for row in config.get("routes", [])}

    def route(address: str) -> str | None:
        found = routes.get(address)
        if found is None and registry is not None:
            found = registry.endpoints().get(address)
        return found

    directory.route = route
    listen = (config["listen"]["host"], int(config["listen"]["port"]))
    mailbox = Mailbox(
        root / config["store"],
        address=address,
        signer=signer,
        directory=directory,
        sequence_floor=int(config.get("sequence_floor", 0)),
    )
    outbox = Outbox(
        root / config["outbox_store"],
        sender=address,
        directory=directory,
        transport=http_transport(route),
    )

    def legacy_targets(destination: Mapping[str, Any] | None) -> list[str]:
        if destination is not None:
            being = destination.get("being_ref", "")
            return [] if being in homes or not directory.is_member(being) else [being]
        try:
            members = lane.snapshot(tribe_ref, clock()).value["members"]
        except Exception:
            return []
        return [
            row["principal_id"]
            for row in members
            if row.get("state") == "active"
            and row["principal_id"] not in homes
            and row["principal_id"] != being_ref
        ]

    def recipients_for(
        tribe: str,
    ) -> Callable[[Mapping[str, Any] | None], list[str]]:
        def recipients(destination: Mapping[str, Any] | None) -> list[str]:
            # One home per member being: the being's integrating conversation
            # takes the message and routes it inside the being.
            table = registry.homes(tribe) if registry is not None else homes
            if destination is not None:
                home = table.get(destination.get("being_ref", ""))
                return [] if home is None else [home]
            return [
                home
                for being, home in table.items()
                if directory.is_member(being, tribe)
            ]

        return recipients

    recipients = recipients_for(tribe_ref)

    channel = MailboxChannel(
        mailbox=mailbox,
        outbox=outbox,
        author={"being_ref": being_ref, "embodiment_id": embodiment_id},
        signer=signer,
        recipients=recipients,
        policy={"address": address, "tribe_ref": tribe_ref, "homes": homes},
        legacy=legacy,
        legacy_targets=legacy_targets,
        tribe_ref=tribe_ref,
        recipients_for=recipients_for,
        routed=lambda address: route(address) is not None,
        membership=registry,
        archive=archive,
        name_of=None if labels is None else _echo_name(labels),
        echo=None
        if "echo" not in config
        else journal_echo(
            socket_path=config["echo"]["socket"],
            surface_ref=config["echo"]["surface_ref"],
            audience=config["echo"]["audience"],
        ),
    )
    peers = sorted({url for other, url in routes.items() if other != address})
    published = (
        None if state_root is None else published_authority(state_root, authority)
    )
    return MailboxHost(
        listen,
        mailbox,
        outbox,
        bindings=(own,),
        directory=directory,
        peers=tuple(peers),
        authorities=() if published is None else (published,),
        echo_retry=None if channel.echo is None else channel.retry_echoes,
    ), channel


def published_authority(
    state_root: Path, authority: Any, bundle_name: str = "runtime.json"
) -> dict[str, Any] | None:
    """This being's public authority and signed history, for peers to adopt.

    Read from the runtime bundle's public fields and published only when its
    verified current epoch is exactly the one the runtime serves; otherwise
    nothing is published (peers then keep needing an operator adoption).
    """
    from .operator_messaging import public_authority_history
    from .operator_rebirth import AUTHORITY_SCHEMA
    from .runtime import _read_bundle, _safe_file

    try:
        path = _safe_file(Path(state_root), bundle_name, must_exist=True)
        bundle = _read_bundle(path)
        document = {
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
        history = list(bundle["authority_history"])
        verified = public_authority_history(document, history)
    except Exception:
        return None
    if verified.active != getattr(authority, "active", authority):
        return None
    return {"document": document, "history": history}


HISTORY_ARCHIVE_SCHEMA = "dm.tribe.history-archive/v1"


class ArchivedHistory:
    """Read-only history of a replaced group application, from its archive."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)
        receipt = _decode((self.directory / "migration-receipt.json").read_bytes())
        raw = (self.directory / "history.jsonl").read_bytes()
        if receipt.get("schema") != HISTORY_ARCHIVE_SCHEMA or _sha256(
            raw
        ) != receipt.get("history_sha256"):
            raise MailboxError("archive_corrupt")
        self.receipt = receipt
        self._rows = [json.loads(line) for line in raw.splitlines() if line]
        if len(self._rows) != receipt.get("rows"):
            raise MailboxError("archive_corrupt")

    def rows(self, *, after: int = 0, limit: int = 256) -> list[dict[str, Any]]:
        found = [row for row in self._rows if int(row["inbox_sequence"]) > after]
        return found[: max(1, min(limit, 1024))]


def archive_group_history(
    *,
    legacy: Any,
    mailbox: Mailbox,
    archive_dir: Path,
    store_files: Mapping[str, Path],
    floor: int,
    page_limit: int = 100,
) -> dict[str, Any]:
    """Keep every message of a replaced group application; delete nothing.

    1. Imports into the mailbox every message the legacy group admitted after
       the mailbox cutover (its cursor), so the integrator's reader keeps one
       monotonic sequence and nothing is delivered twice.
    2. Exports the complete legacy history, oldest first, to
       `history.jsonl`, copies the legacy store files byte-exact, writes
       `SHA256SUMS` and a migration receipt, and makes the archive read-only.

    Repeating it over a finished archive verifies it and returns its receipt.
    """
    import os
    import shutil

    archive_dir = Path(archive_dir)
    receipt_path = archive_dir / "migration-receipt.json"
    if receipt_path.exists():
        return dict(ArchivedHistory(archive_dir).receipt)
    imported = 0
    while True:
        rows = legacy.page(after=mailbox.legacy_after(), limit=page_limit)
        if not rows:
            break
        progressed = False
        for row in rows:
            sequence = int(row["inbox_sequence"])
            if sequence > mailbox.legacy_after():
                progressed = True
                if mailbox.import_legacy(row["message"], sequence):
                    imported += 1
        if not progressed:
            break
    history: list[bytes] = []
    after = 0
    while True:
        rows = legacy.page(after=after, limit=page_limit)
        rows = [row for row in rows if int(row["inbox_sequence"]) > after]
        if not rows:
            break
        for row in rows:
            # The whole retained row: message and, where kept, its evidence.
            history.append(
                canonical_bytes(
                    {**dict(row), "inbox_sequence": int(row["inbox_sequence"])}
                )
            )
        after = int(rows[-1]["inbox_sequence"])
    # Every message admitted after the cutover (`floor`, the mailbox block's
    # `sequence_floor`) is now in the mailbox.
    for line in history:
        row = json.loads(line)
        if row["inbox_sequence"] <= floor:
            continue
        message = row["message"]
        if not mailbox.has(message.get("being_ref"), message.get("event_id")):
            raise MailboxError("archive_import_incomplete")
    staging = archive_dir.with_name(archive_dir.name + ".partial")
    if staging.exists():
        shutil.rmtree(staging)
    (staging / "stores").mkdir(parents=True, mode=0o700)
    raw = b"".join(line + b"\n" for line in history)
    (staging / "history.jsonl").write_bytes(raw)
    sums = {"history.jsonl": _sha256(raw)}
    for name, source in sorted(store_files.items()):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}", name):
            raise MailboxError("archive_store_name_invalid")
        target = staging / "stores" / name
        shutil.copyfile(source, target)
        if _sha256(target.read_bytes()) != _sha256(Path(source).read_bytes()):
            raise MailboxError("archive_copy_mismatch")
        sums["stores/" + name] = _sha256(target.read_bytes())
    (staging / "SHA256SUMS").write_text(
        "".join(f"{digest}  {name}\n" for name, digest in sorted(sums.items()))
    )
    receipt = {
        "schema": HISTORY_ARCHIVE_SCHEMA,
        "rows": len(history),
        "history_sha256": sums["history.jsonl"],
        "first_sequence": json.loads(history[0])["inbox_sequence"] if history else None,
        "last_sequence": json.loads(history[-1])["inbox_sequence"] if history else None,
        "mailbox_floor": floor,
        "imported_after_cutover": imported,
        "legacy_after": mailbox.legacy_after(),
        "files": sums,
    }
    (staging / "migration-receipt.json").write_bytes(canonical_bytes(receipt))
    for path in sorted(staging.rglob("*"), reverse=True):
        os.chmod(path, 0o555 if path.is_dir() else 0o444)
    os.chmod(staging, 0o555)
    os.replace(staging, archive_dir)
    return dict(ArchivedHistory(archive_dir).receipt)


def _decode(raw: bytes) -> dict[str, Any]:
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise MailboxError("corrupt_record")
    return value
