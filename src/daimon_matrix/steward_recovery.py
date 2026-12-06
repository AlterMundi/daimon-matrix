"""Steward key recovery by email and additional steward devices.

Normative contract: `specs/tribe-membership.md` §3.2 and §3.3. The steward
(Nicolás) may register more than one passkey; any active one signs. When no
registered device is at hand he asks for recovery on the signing page: this
service mails a single-use link, valid for a short time, to the address the
host's owner configured privately. The link opens a WebAuthn registration on
the new device; the device then signs the `dm.tribe.steward-credential/v1`
record that adds it (proof of possession).

The new key is held for 24 hours. A notice goes to the steward's general
conversation (the integrating conversation) and to the same address, with a
cancel link. An already registered passkey can approve it at once; otherwise it
becomes active when the hold ends without a cancellation. Nicolás and CompAII
together may also activate it at once (§3.3, `approve-joint`).

On the wire an added key is accepted when an active steward key signed the
record, or jointly: the new key's own signature plus the co-signature of the
tribe's co-signer (CompAII). The co-signature is applied by CompAII's operator
under its body key, as for admissions; this service never holds that key.

Receipts never contain the address or a token. Nothing here reads mail, starts
model attention or grants a resource.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.server
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from daimon_core.canonical import b64url, canonical_bytes

from .steward_passkey import (
    PasskeyError,
    StewardKey,
    key_from_registration,
    signing_request,
    steward_entries,
)
from .tribe_membership import (
    CREDENTIAL_SCHEMA,
    MembershipError,
    credential_body,
    with_steward,
)

RECEIPT_SCHEMA = "dm.tribe.steward-recovery-receipt/v1"
CONFIG_SCHEMA = "dm.tribe.steward-recovery-config/v1"
HOLD_MS = 24 * 3600 * 1000
TOKEN_MS = 15 * 60 * 1000
MAX_BODY = 64 * 1024
MAX_OPEN = 3
ZONE = "America/Argentina/Buenos_Aires"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS recovery_request (at_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_token (
  digest TEXT PRIMARY KEY,
  purpose TEXT NOT NULL,
  pending_id TEXT,
  expires_ms INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 0,
  challenge TEXT
);
CREATE TABLE IF NOT EXISTS recovery_pending (
  pending_id TEXT PRIMARY KEY,
  created_ms INTEGER NOT NULL,
  kid TEXT NOT NULL,
  descriptor TEXT NOT NULL,
  request TEXT NOT NULL,
  record TEXT,
  state TEXT NOT NULL,
  hold_until_ms INTEGER,
  approved_by TEXT,
  changed_ms INTEGER NOT NULL
);
"""


class RecoveryError(ValueError):
    """A refused step; `code` is stable and safe to show, `status` is HTTP."""

    def __init__(self, code: str, status: int = 400) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _token_text(value: Any) -> str:
    if not isinstance(value, str) or not 20 <= len(value) <= 128:
        raise RecoveryError("recovery_link_invalid")
    return value


def _when(ms: int) -> str:
    moment = datetime.fromtimestamp(ms / 1000, ZoneInfo(ZONE))
    return moment.strftime("%d/%m/%Y a las %H:%M") + " (hora de Argentina)"


# -- notices ---------------------------------------------------------------------


def mail_sender(
    command: Sequence[str], *, sender: str, address_file: Path
) -> Callable[[str, str], None]:
    """Send a plain-text mail through the host's existing outbound route.

    The recipient is read from `address_file` at each send (owner-held,
    never in the repository). `command` reads the raw message on stdin, such
    as `himalaya -a <account> message send`. Failures raise without echoing
    the command's output, which may contain the address.
    """

    def send(subject: str, text: str) -> None:
        address = address_file.read_text(encoding="utf-8").strip()
        if "@" not in address or "\n" in address or len(address) > 254:
            raise RecoveryError("recovery_address_invalid", 503)
        message = EmailMessage()
        message["From"] = sender
        message["To"] = address
        message["Subject"] = subject
        message["Date"] = formatdate(localtime=False)
        message["Message-ID"] = make_msgid(domain=sender.rsplit("@", 1)[-1].strip(">"))
        message.set_content(text)
        try:
            done = subprocess.run(
                list(command),
                input=message.as_bytes(),
                capture_output=True,
                timeout=90,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RecoveryError("recovery_mail_failed", 503) from error
        if done.returncode != 0:
            raise RecoveryError("recovery_mail_failed", 503)

    return send


def journal_notice(
    socket_path: str, surface_ref: str, audience: Any
) -> Callable[[str], None]:
    """Post a notice to the paired human's general conversation.

    Same owner-local journal and publication shape as the mailbox echo.
    """
    from .mandatory_echo import ConversationJournalTransport, _hash

    transport = ConversationJournalTransport(Path(socket_path))

    def notify(text: str) -> None:
        binding = hashlib.sha256(text.encode("utf-8") + os.urandom(16)).hexdigest()
        not_after = time.time_ns() // 1_000_000 + 600_000
        request = {
            "schema": "dm.visibility.publication/v1",
            "publication_id": str(
                uuid.uuid5(uuid.NAMESPACE_URL, f"dm:visibility:{binding}:{not_after}:0")
            ),
            "binding_sha256": binding,
            "not_after_ms": not_after,
            "surface_ref": surface_ref,
            "audience": json.loads(json.dumps(audience)),
            "part_index": 0,
            "part_count": 1,
            "text": text[:4000],
        }
        transport.send(request)
        transport.confirm_publications(
            [
                {
                    "publication_id": request["publication_id"],
                    "request_sha256": _hash(request),
                }
            ]
        )

    return notify


# -- the recovery state ----------------------------------------------------------


class StewardRecovery:
    """Recovery requests, held registrations and the steward's active keys."""

    def __init__(
        self,
        state_dir: Path,
        *,
        steward: Any,
        tribe_ref: str,
        rp_id: str,
        origins: Sequence[str],
        base_url: str,
        mail: Callable[[str, str], None],
        notify: Callable[[str], None] | None = None,
        clock: Callable[[], int] | None = None,
        hold_ms: int = HOLD_MS,
        token_ms: int = TOKEN_MS,
        per_hour: int = 3,
        per_day: int = 6,
        min_interval_ms: int = 60_000,
    ) -> None:
        self.root = StewardKey.parse(steward)
        self.tribe_ref = tribe_ref
        self.rp_id = rp_id
        self.origins = list(origins)
        self.base_url = base_url if base_url.endswith("/") else base_url + "/"
        self.mail = mail
        self.notify = notify
        self.clock = clock or (lambda: time.time_ns() // 1_000_000)
        self.hold_ms = hold_ms
        self.token_ms = token_ms
        self.per_hour = per_hour
        self.per_day = per_day
        self.min_interval_ms = min_interval_ms
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(
            self.state_dir / "recovery.sqlite",
            isolation_level=None,
            timeout=30,
            check_same_thread=False,
        )
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    # -- receipts and notices ---------------------------------------------

    def _receipt(self, event: str, **fields: Any) -> dict[str, Any]:
        receipt = {"schema": RECEIPT_SCHEMA, "event": event, "at_ms": self.clock()}
        receipt.update({k: v for k, v in fields.items() if v is not None})
        path = self.state_dir / "receipts.jsonl"
        with open(path, "ab") as handle:
            handle.write(canonical_bytes(receipt) + b"\n")
        os.chmod(path, 0o600)
        return receipt

    def _tell(self, subject: str, text: str, pending_id: str) -> None:
        """Mail and the general conversation; each outcome is a receipt."""
        try:
            self.mail(subject, text)
            mailed = "sent"
        except RecoveryError as error:
            mailed = error.code
        conversation = "not_configured"
        if self.notify is not None:
            try:
                self.notify(subject + "\n\n" + text)
                conversation = "sent"
            except Exception:
                conversation = "failed"
        self._receipt(
            "notice", pending_id=pending_id, mail=mailed, conversation=conversation
        )

    def link(self, fragment: str) -> str:
        return self.base_url + "recuperar.html#" + fragment

    # -- keys -------------------------------------------------------------

    def active_keys(self) -> dict[str, StewardKey]:
        keys = {self.root.kid: self.root}
        for (descriptor,) in self._db.execute(
            "SELECT descriptor FROM recovery_pending WHERE state='active'"
            " ORDER BY created_ms"
        ).fetchall():
            key = StewardKey.parse(json.loads(descriptor))
            keys[key.kid] = key
        return keys

    def _export(self) -> None:
        """credentials.json: the steward's active keys and their signed records."""
        rows = self._db.execute(
            "SELECT pending_id, kid, descriptor, record, approved_by, changed_ms"
            " FROM recovery_pending WHERE state='active' ORDER BY created_ms"
        ).fetchall()
        exported = {
            "schema": "dm.tribe.steward-credentials/v1",
            "steward_kid": self.root.kid,
            "pinned": self.root.published(),
            "added": [
                {
                    "pending_id": pending_id,
                    "kid": kid,
                    "credential": json.loads(descriptor),
                    "record": json.loads(record),
                    "approved_by": approved_by,
                    "activated_at_ms": changed,
                    # A record signed only by the new key needs CompAII's
                    # co-signature before receivers accept it (§3.2).
                    "needs_co_signature": approved_by in ("hold", "joint"),
                }
                for pending_id, kid, descriptor, record, approved_by, changed in rows
            ],
        }
        path = self.state_dir / "credentials.json"
        temporary = path.with_suffix(".tmp")
        temporary.write_bytes(json.dumps(exported, indent=2).encode() + b"\n")
        os.chmod(temporary, 0o600)
        temporary.replace(path)

    # -- 1. request -------------------------------------------------------

    def request(self) -> dict[str, Any]:
        """Mail a single-use registration link, within the rate limits."""
        with self._lock:
            now = self.clock()
            self.tick()
            times = [
                at
                for (at,) in self._db.execute(
                    "SELECT at_ms FROM recovery_request WHERE at_ms > ?",
                    (now - 24 * 3600 * 1000,),
                ).fetchall()
            ]
            open_count = self._db.execute(
                "SELECT COUNT(*) FROM recovery_pending WHERE state IN"
                " ('registering','hold')"
            ).fetchone()[0]
            if (
                len(times) >= self.per_day
                or sum(1 for at in times if at > now - 3600 * 1000) >= self.per_hour
                or (times and max(times) > now - self.min_interval_ms)
                or open_count >= MAX_OPEN
            ):
                self._receipt("request", outcome="rate_limited")
                raise RecoveryError("recovery_rate_limited", 429)
            self._db.execute("INSERT INTO recovery_request VALUES (?)", (now,))
            token = secrets.token_urlsafe(32)
            self._db.execute(
                "INSERT INTO recovery_token (digest, purpose, expires_ms)"
                " VALUES (?, 'register', ?)",
                (_digest(token), now + self.token_ms),
            )
        minutes = self.token_ms // 60_000
        try:
            self.mail(
                "Firma de la tribu: registrar un dispositivo nuevo",
                "Se pidió registrar un dispositivo nuevo para firmar en la tribu.\n\n"
                f"Abrí este enlace en el dispositivo nuevo dentro de {minutes}"
                " minutos. Sirve una sola vez:\n\n"
                f"{self.link('alta=' + token)}\n\n"
                "El dispositivo queda en espera 24 horas antes de poder firmar, y"
                " te avisamos por acá y en tu conversación general con CompAII.\n\n"
                "Si no fuiste vos, ignorá este correo: sin el enlace no pasa nada.\n",
            )
        except RecoveryError:
            self._receipt("request", outcome="mail_failed")
            raise
        self._receipt("request", outcome="mail_sent")
        return {"ok": True, "minutes": minutes}

    def _token(self, token: Any, purpose: str) -> tuple[str, str | None, str | None]:
        digest = _digest(_token_text(token))
        row = self._db.execute(
            "SELECT pending_id, expires_ms, used, attempts, challenge FROM"
            " recovery_token WHERE digest=? AND purpose=?",
            (digest, purpose),
        ).fetchone()
        if row is None or row[2] or row[1] <= self.clock() or row[3] >= 5:
            raise RecoveryError("recovery_link_invalid", 410)
        return digest, row[0], row[4]

    # -- 2. registration on the new device --------------------------------

    def options(self, token: Any) -> dict[str, Any]:
        """WebAuthn creation options bound to this link."""
        with self._lock:
            digest, _, _ = self._token(token, "register")
            challenge = secrets.token_bytes(32)
            self._db.execute(
                "UPDATE recovery_token SET challenge=?, attempts=attempts+1"
                " WHERE digest=?",
                (b64url(challenge), digest),
            )
        excluded = [
            {"type": "public-key", "id": key.descriptor["credential_id"]}
            for key in self.active_keys().values()
            if key.descriptor is not None
        ]
        return {
            "rp": {"id": self.rp_id, "name": "Firma de la tribu"},
            "user": {
                "id": b64url(secrets.token_bytes(16)),
                "name": "firma-tribu",
                "displayName": "Firma de la tribu",
            },
            "challenge": b64url(challenge),
            "pubKeyCredParams": [
                {"type": "public-key", "alg": -7},
                {"type": "public-key", "alg": -8},
            ],
            "authenticatorSelection": {
                "residentKey": "preferred",
                "userVerification": "required",
            },
            "excludeCredentials": excluded,
            "attestation": "none",
            "timeout": 180000,
        }

    def register(self, token: Any, registration: Any) -> dict[str, Any]:
        """Import the new device's key; returns what it signs to prove possession."""
        with self._lock:
            digest, _, challenge = self._token(token, "register")
            if challenge is None:
                raise RecoveryError("recovery_link_invalid", 410)
            try:
                descriptor = key_from_registration(
                    registration,
                    rp_id=self.rp_id,
                    origins=self.origins,
                    challenge=_unb64(challenge),
                )
            except PasskeyError as error:
                self._receipt("register", outcome=error.code)
                raise RecoveryError(error.code) from error
            key = StewardKey.parse(descriptor)
            if key.kid in self.active_keys():
                raise RecoveryError("recovery_key_already_active", 409)
            now = self.clock()
            body = credential_body(
                tribe_ref=self.tribe_ref,
                steward_kid=self.root.kid,
                action="add",
                credential=descriptor,
                issued_at_ms=now,
            )
            request = signing_request(
                key, [(CREDENTIAL_SCHEMA, body)], issued_at_ms=now
            )
            pending_id = str(uuid.uuid4())
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "UPDATE recovery_token SET used=1 WHERE digest=?", (digest,)
                )
                self._db.execute(
                    "INSERT INTO recovery_pending (pending_id, created_ms, kid,"
                    " descriptor, request, state, changed_ms)"
                    " VALUES (?, ?, ?, ?, ?, 'registering', ?)",
                    (
                        pending_id,
                        now,
                        key.kid,
                        json.dumps(descriptor),
                        json.dumps(request),
                        now,
                    ),
                )
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")
            self._receipt(
                "register", outcome="registered", pending_id=pending_id, kid=key.kid
            )
            return {"pending_id": pending_id, "pedido": request}

    def _pending(self, pending_id: Any) -> dict[str, Any]:
        if not isinstance(pending_id, str) or len(pending_id) != 36:
            raise RecoveryError("recovery_unknown", 404)
        row = self._db.execute(
            "SELECT pending_id, created_ms, kid, descriptor, request, record, state,"
            " hold_until_ms, approved_by FROM recovery_pending WHERE pending_id=?",
            (pending_id,),
        ).fetchone()
        if row is None:
            raise RecoveryError("recovery_unknown", 404)
        names = (
            "pending_id",
            "created_ms",
            "kid",
            "descriptor",
            "request",
            "record",
            "state",
            "hold_until_ms",
            "approved_by",
        )
        found = dict(zip(names, row, strict=True))
        found["descriptor"] = json.loads(found["descriptor"])
        found["request"] = json.loads(found["request"])
        return found

    def confirm(self, pending_id: Any, assertion: Any) -> dict[str, Any]:
        """The new device's own signature; starts the hold and the notices."""
        with self._lock:
            pending = self._pending(pending_id)
            now = self.clock()
            if (
                pending["state"] != "registering"
                or pending["created_ms"] + self.token_ms <= now
            ):
                raise RecoveryError("recovery_link_invalid", 410)
            key = StewardKey.parse(pending["descriptor"])
            try:
                entry = steward_entries(key, pending["request"], assertion)[0]
            except (PasskeyError, KeyError, TypeError) as error:
                code = getattr(error, "code", "passkey_assertion_invalid")
                self._receipt("confirm", outcome=code, pending_id=pending["pending_id"])
                raise RecoveryError(code) from error
            body = pending["request"]["documents"][0]["body"]
            record = with_steward(body, entry)
            hold_until = now + self.hold_ms
            cancel = secrets.token_urlsafe(32)
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "UPDATE recovery_pending SET record=?, state='hold',"
                    " hold_until_ms=?, changed_ms=? WHERE pending_id=?",
                    (json.dumps(record), hold_until, now, pending["pending_id"]),
                )
                self._db.execute(
                    "INSERT INTO recovery_token (digest, purpose, pending_id,"
                    " expires_ms) VALUES (?, 'cancel', ?, ?)",
                    (_digest(cancel), pending["pending_id"], hold_until),
                )
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")
            self._receipt(
                "hold",
                pending_id=pending["pending_id"],
                kid=key.kid,
                until_ms=hold_until,
            )
        self._tell(
            "Firma de la tribu: se registró un dispositivo nuevo",
            "Se registró un dispositivo nuevo para firmar en la tribu"
            f" (llave {key.kid}).\n\n"
            f"Queda activo el {_when(hold_until)}, salvo que lo canceles.\n\n"
            "Si no fuiste vos, cancelalo ahora:\n"
            f"{self.link('cancelar=' + cancel)}\n\n"
            "Si fuiste vos y querés usarlo ya, aprobalo con un dispositivo que ya"
            " tenga registrada la firma:\n"
            f"{self.link('aprobar=' + pending['pending_id'])}\n",
            pending["pending_id"],
        )
        return {"ok": True, "hold_until_ms": hold_until, "kid": key.kid}

    # -- 3. hold: approve, cancel, activate --------------------------------

    def approval(self, pending_id: Any) -> dict[str, Any]:
        """What each active passkey signs to approve a held key at once."""
        with self._lock:
            pending = self._pending(pending_id)
            if pending["state"] != "hold":
                raise RecoveryError("recovery_not_on_hold", 409)
            body = pending["request"]["documents"][0]["body"]
            now = self.clock()
            requests = [
                signing_request(key, [(CREDENTIAL_SCHEMA, body)], issued_at_ms=now)
                for key in self.active_keys().values()
                if key.descriptor is not None
            ]
            return {
                "pending_id": pending["pending_id"],
                "kid": pending["kid"],
                "created_ms": pending["created_ms"],
                "hold_until_ms": pending["hold_until_ms"],
                "pedidos": requests,
            }

    def approve(self, pending_id: Any, pedido: Any, assertion: Any) -> dict[str, Any]:
        """An active passkey signs the addition: active now."""
        with self._lock:
            pending = self._pending(pending_id)
            if pending["state"] != "hold":
                raise RecoveryError("recovery_not_on_hold", 409)
            body = pending["request"]["documents"][0]["body"]
            try:
                kid = pedido["batch"]["steward_kid"]
                key = self.active_keys()[kid]
                documents = pedido["documents"]
                if len(documents) != 1 or documents[0]["body"] != body:
                    raise PasskeyError("passkey_document_not_in_batch")
                entry = steward_entries(key, pedido, assertion)[0]
            except (PasskeyError, KeyError, TypeError) as error:
                code = getattr(error, "code", "passkey_assertion_invalid")
                self._receipt("approve", outcome=code, pending_id=pending["pending_id"])
                raise RecoveryError(code) from error
            record = with_steward(body, entry)
            self._activate(pending, record=record, approved_by=kid)
        return {"ok": True, "kid": pending["kid"]}

    def approve_joint(self, pending_id: str) -> dict[str, Any]:
        """Nicolás and CompAII together (§3.3): active now, on his explicit ask."""
        with self._lock:
            pending = self._pending(pending_id)
            if pending["state"] != "hold":
                raise RecoveryError("recovery_not_on_hold", 409)
            self._activate(pending, record=None, approved_by="joint")
        return {"ok": True, "kid": pending["kid"]}

    def cancel(self, token: Any) -> dict[str, Any]:
        with self._lock:
            digest, pending_id, _ = self._token(token, "cancel")
            pending = self._pending(pending_id)
            if pending["state"] not in ("hold", "registering"):
                raise RecoveryError("recovery_not_on_hold", 409)
            now = self.clock()
            self._db.execute(
                "UPDATE recovery_pending SET state='cancelled', changed_ms=?"
                " WHERE pending_id=?",
                (now, pending_id),
            )
            self._db.execute(
                "UPDATE recovery_token SET used=1 WHERE digest=?", (digest,)
            )
            self._receipt("cancel", pending_id=pending_id, kid=pending["kid"])
        self._tell(
            "Firma de la tribu: dispositivo cancelado",
            f"Se canceló el dispositivo nuevo (llave {pending['kid']}). No va a"
            " poder firmar.\n",
            str(pending_id),
        )
        return {"ok": True}

    def _activate(
        self, pending: Mapping[str, Any], *, record: Any, approved_by: str
    ) -> None:
        now = self.clock()
        values: list[Any] = [approved_by, now]
        assignment = "state='active', approved_by=?, changed_ms=?"
        if record is not None:
            assignment += ", record=?"
            values.append(json.dumps(record))
        self._db.execute(
            f"UPDATE recovery_pending SET {assignment} WHERE pending_id=?",
            (*values, pending["pending_id"]),
        )
        self._db.execute(
            "UPDATE recovery_token SET used=1 WHERE pending_id=?",
            (pending["pending_id"],),
        )
        self._receipt(
            "active",
            pending_id=pending["pending_id"],
            kid=pending["kid"],
            approved_by=approved_by,
        )
        self._export()
        how = {
            "hold": "terminó la espera de 24 horas sin cancelación",
            "joint": "lo aprobaron Nicolás y CompAII juntos",
        }.get(approved_by, "lo aprobó un dispositivo ya registrado")
        self._tell(
            "Firma de la tribu: dispositivo nuevo activo",
            f"El dispositivo nuevo (llave {pending['kid']}) ya puede firmar: {how}.\n",
            str(pending["pending_id"]),
        )

    def tick(self) -> None:
        """Activate held keys whose hold ended; expire stale registrations."""
        with self._lock:
            now = self.clock()
            self._db.execute(
                "UPDATE recovery_pending SET state='expired', changed_ms=? WHERE"
                " state='registering' AND created_ms <= ?",
                (now, now - self.token_ms),
            )
            self._db.execute(
                "DELETE FROM recovery_token WHERE expires_ms <= ?", (now - HOLD_MS,)
            )
            self._db.execute(
                "DELETE FROM recovery_request WHERE at_ms <= ?",
                (now - 2 * 24 * 3600 * 1000,),
            )
            due = [
                pending_id
                for (pending_id,) in self._db.execute(
                    "SELECT pending_id FROM recovery_pending WHERE state='hold'"
                    " AND hold_until_ms <= ?",
                    (now,),
                ).fetchall()
            ]
            for pending_id in due:
                self._activate(
                    self._pending(pending_id), record=None, approved_by="hold"
                )

    def status(self) -> list[dict[str, Any]]:
        """Public state of every registration (no tokens, no address)."""
        return [
            {
                "pending_id": row[0],
                "kid": row[1],
                "state": row[2],
                "created_ms": row[3],
                "hold_until_ms": row[4],
                "approved_by": row[5],
            }
            for row in self._db.execute(
                "SELECT pending_id, kid, state, created_ms, hold_until_ms, approved_by"
                " FROM recovery_pending ORDER BY created_ms"
            ).fetchall()
        ]


def _unb64(text: str) -> bytes:
    from daimon_core.canonical import unb64url

    return bytes(unb64url(text))


# -- HTTP ------------------------------------------------------------------------


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "steward-recovery"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        # Paths carry no token (links use the URL fragment); keep logs quiet.
        return

    def _answer(self, status: int, value: Mapping[str, Any]) -> None:
        raw = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        self._answer(404, {"error": "not_found"})

    def do_POST(self) -> None:
        recovery: StewardRecovery = self.server.recovery  # type: ignore[attr-defined]
        try:
            length = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            self._answer(413, {"error": "request_too_large"})
            return
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(data, dict):
                raise ValueError
        except ValueError:
            self._answer(400, {"error": "invalid_request"})
            return
        routes: dict[str, Callable[[], dict[str, Any]]] = {
            "/api/recuperar": recovery.request,
            "/api/alta/opciones": lambda: {
                "options": recovery.options(data.get("token"))
            },
            "/api/alta/registro": lambda: recovery.register(
                data.get("token"), data.get("registration")
            ),
            "/api/alta/firma": lambda: recovery.confirm(
                data.get("pending_id"), data.get("assertion")
            ),
            "/api/aprobar/pedido": lambda: recovery.approval(data.get("pending_id")),
            "/api/aprobar": lambda: recovery.approve(
                data.get("pending_id"), data.get("pedido"), data.get("assertion")
            ),
            "/api/cancelar": lambda: recovery.cancel(data.get("token")),
        }
        action = routes.get(self.path)
        if action is None:
            self._answer(404, {"error": "not_found"})
            return
        try:
            self._answer(200, action())
        except RecoveryError as error:
            self._answer(error.status, {"error": error.code})
        except (MembershipError, PasskeyError) as error:
            self._answer(400, {"error": error.code})
        except Exception:
            self._answer(500, {"error": "recovery_unavailable"})


def serve(recovery: StewardRecovery, host: str, port: int) -> None:
    server = http.server.ThreadingHTTPServer((host, port), _Handler)
    server.recovery = recovery  # type: ignore[attr-defined]
    stopping = threading.Event()

    def ticking() -> None:
        while not stopping.wait(60):
            with contextlib.suppress(Exception):
                recovery.tick()

    threading.Thread(target=ticking, name="steward-recovery-hold", daemon=True).start()
    try:
        server.serve_forever()
    finally:
        stopping.set()
        server.server_close()


# -- configuration and command ---------------------------------------------------


def load(config_path: Path) -> tuple[StewardRecovery, dict[str, Any]]:
    """Build the service from its owner-held configuration file."""
    config = json.loads(Path(config_path).read_bytes())
    if config.get("schema") != CONFIG_SCHEMA:
        raise RecoveryError("recovery_config_invalid")
    steward = json.loads(Path(config["steward"]).read_bytes())
    mail = config["mail"]
    send = mail_sender(
        mail["command"], sender=mail["from"], address_file=Path(config["address_file"])
    )
    echo = config.get("echo")
    notify = (
        None
        if not echo
        else journal_notice(echo["socket"], echo["surface_ref"], echo["audience"])
    )
    limits = config.get("limits", {})
    recovery = StewardRecovery(
        Path(config["state_dir"]),
        steward=steward,
        tribe_ref=config["tribe_ref"],
        rp_id=config["rp_id"],
        origins=config["origins"],
        base_url=config["base_url"],
        mail=send,
        notify=notify,
        hold_ms=int(config.get("hold_seconds", HOLD_MS // 1000)) * 1000,
        token_ms=int(config.get("token_seconds", TOKEN_MS // 1000)) * 1000,
        per_hour=int(limits.get("per_hour", 3)),
        per_day=int(limits.get("per_day", 6)),
        min_interval_ms=int(limits.get("min_interval_seconds", 60)) * 1000,
    )
    return recovery, config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m daimon_matrix.steward_recovery")
    parser.add_argument("--config", required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve", help="serve the recovery API on the local listener")
    commands.add_parser("status", help="registrations and their state (public data)")
    joint = commands.add_parser(
        "approve-joint",
        help="activate a held key now: Nicolás asked CompAII explicitly (§3.3)",
    )
    joint.add_argument("--pending", required=True)
    arguments = parser.parse_args(argv)
    recovery, config = load(Path(arguments.config))
    try:
        if arguments.command == "serve":
            listen = config["listen"]
            serve(recovery, listen["host"], int(listen["port"]))
        elif arguments.command == "status":
            recovery.tick()
            sys.stdout.write(json.dumps(recovery.status(), indent=2) + "\n")
        else:
            sys.stdout.write(
                json.dumps(recovery.approve_joint(arguments.pending)) + "\n"
            )
    except RecoveryError as error:
        sys.stderr.write(error.code + "\n")
        return 2
    finally:
        recovery.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
