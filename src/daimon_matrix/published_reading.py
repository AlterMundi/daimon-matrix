"""What a member of the tribe published for it, read from its own host.

One request and one answer, over the mailbox server, that keep nothing there: no
mail, no retry, no echo, and nobody is woken. What an author published as
`tribe-shared` is read by whoever is a member at the moment of reading; the
author gives that by publishing so, and takes it away by withdrawing it
(specs/source-ancestry.md §8.2). Nothing else is served here.

What arrives is data: it goes through the reader's own `incoming` and `pull`,
into quarantine, and nothing of it is promoted.
"""

from __future__ import annotations

import http.client
import json
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from typing import Any, cast
from urllib.parse import urlsplit

from daimon_core.canonical import canonical_bytes

from .mailbox import (
    ADDRESS,
    BEING_REF,
    PUBLISHED_PATH,
    LaneDirectory,
    Mailbox,
    MailboxError,
    _sign,
    _uuid,
    _verified,
)
from .sources import SourceError, SourceRegistry, validate_source_selector

REQUEST_SCHEMA = "dm.source.read-request/v1"
ANSWER_SCHEMA = "dm.source.read-answer/v1"
RESULT_SCHEMA = "dm.source.read-result/v1"
# The whole answer, for whoever makes it and whoever reads it.
ANSWER_BYTES = 8 * 1024 * 1024
# What its items may take: the author's cursor and the wrapping go beside them.
ITEM_BYTES = 6 * 1024 * 1024
ITEMS = 256
REQUEST_LIFE_MS = 120_000
# A reader's clock may be ahead of the author's by this much.
CLOCK_MS = 60_000
# Readings at one time on a host: the intake of messages has its own threads.
READINGS = 2
# For one author, each time it is asked: what is left is read another day.
READ_SECONDS = 30.0
ANSWER_SECONDS = 10.0
PAGES = 32

# Whoever may not read gets this, always the same: that the source is not there,
# that it is not for the tribe and that the asker is not a member are one answer.
DENIED: tuple[int, dict[str, Any]] = (403, {"error": "not_readable"})

_REQUEST_FIELDS = {
    "schema",
    "request_id",
    "from",
    "to",
    "author",
    "tribe_ref",
    "expires_at_ms",
    "selector",
    "cursor",
    "continuation",
}


def _shape(body: Any) -> bool:
    if not isinstance(body, dict) or set(body) != _REQUEST_FIELDS:
        return False
    author = body["author"]
    return (
        body["schema"] == REQUEST_SCHEMA
        and _uuid(body["request_id"])
        and all(
            isinstance(body[k], str) and bool(ADDRESS.match(body[k]))
            for k in ("from", "to")
        )
        and isinstance(author, dict)
        and set(author) == {"being_ref", "embodiment_id"}
        and isinstance(author["being_ref"], str)
        and bool(BEING_REF.match(author["being_ref"]))
        and isinstance(author["embodiment_id"], str)
        and isinstance(body["tribe_ref"], str)
        and type(body["expires_at_ms"]) is int
        and (body["selector"] is None) == (body["cursor"] is None)
        and all(
            body[k] is None or isinstance(body[k], dict)
            for k in ("selector", "cursor", "continuation")
        )
    )


class NotRead(Exception):
    """Why an author gave nothing this time. It is told, and not asked again."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class PublishedReading:
    """Both sides of it, for the one mailbox of this host."""

    def __init__(
        self,
        *,
        registry: SourceRegistry,
        mailbox: Mailbox,
        directory: LaneDirectory,
        author: Mapping[str, str],
        sign: Callable[[bytes], bytes],
        event_signer: Any,
        clock: Callable[[], int],
    ) -> None:
        self.registry = registry
        self.mailbox = mailbox
        self.directory = directory
        self.author = dict(author)
        self._sign = sign
        self._event_signer = event_signer
        self.clock = clock
        self._readings = threading.BoundedSemaphore(READINGS)
        # Authorship of what is read comes from the authority the mailbox
        # adopted for each member: the one root of trust for both.
        registry.member_authority = directory.authority_history
        registry.tribe_author = self._one_tribe

    @property
    def tribe_ref(self) -> str:
        return self.directory.tribe_ref

    # --- the author's side

    def answer(self, raw: bytes) -> tuple[int, dict[str, Any]]:
        """The answer to one request. It writes nothing, whatever it says."""
        try:
            request = json.loads(raw)
        except (ValueError, RecursionError):
            request = None
        if (
            not isinstance(request, dict)
            or set(request) != {"request", "signature"}
            or not _shape(request["request"])
        ):
            return 400, {"error": "invalid_request"}
        body = request["request"]
        if not self._may_read(body, request["signature"]):
            return DENIED
        if not self._readings.acquire(blocking=False):
            return 503, {"error": "busy"}
        found, failed = None, None
        try:
            found = self._page(body)
            # What was offered can be withdrawn while the page is made.
            if found is not None and not self._stands(found):
                found = None
        except SourceError as error:
            failed = error.code
        finally:
            self._readings.release()
        # And its reader removed: nothing of what was found is said, nor why not.
        if not self._may_read(body, request["signature"]):
            return DENIED
        if failed is not None:
            return 409, {"error": failed}
        if found is None:
            return DENIED
        answer = {"schema": ANSWER_SCHEMA, "request_id": body["request_id"], **found}
        value = {
            "answer": answer,
            "signature": _sign(self._sign, ANSWER_SCHEMA, answer),
        }
        if len(canonical_bytes(value)) > ANSWER_BYTES:
            return 507, {"error": "answer_too_large"}
        return 200, value

    def _may_read(self, body: Mapping[str, Any], signature: Any) -> bool:
        """A member now, by the same rule that decides who is sent a message."""
        now = int(self.clock())
        tribe = body["tribe_ref"]
        try:
            self.mailbox.check_author(body, signature)
        except MailboxError:
            return False
        return (
            now <= body["expires_at_ms"] <= now + REQUEST_LIFE_MS + CLOCK_MS
            and body["author"]["being_ref"] != self.author["being_ref"]
            and tribe == self.tribe_ref
            and self._one_tribe(self.author["being_ref"])
            and self.directory.held(body["from"], tribe) is None
        )

    def _one_tribe(self, being_ref: str) -> bool:
        """A publication names no tribe: of an author in two, nobody knows which
        it is for."""
        membership = self.directory.membership
        return membership is not None and membership.tribes_of(being_ref) == [
            self.tribe_ref
        ]

    def _page(self, body: Mapping[str, Any]) -> dict[str, Any] | None:
        if body["selector"] is None:
            offered = self.registry.tribe_sources()["sources"]
            return {"sources": offered, "page": None}
        try:
            selector = validate_source_selector(body["selector"])
        except SourceError:
            return None
        page = self.registry.tribe_diff(
            selector=selector,
            request_event_id=body["request_id"],
            requester_me_id=body["author"]["being_ref"],
            requester_cursor=body["cursor"],
            max_items=ITEMS,
            max_bytes=ITEM_BYTES,
            continuation=body["continuation"],
        )
        return None if page is None else {"sources": None, "page": page}

    def _stands(self, found: Mapping[str, Any]) -> bool:
        if found["page"] is not None:
            return self.registry.still_offered(found["page"])
        return bool(self.registry.tribe_sources()["sources"] == found["sources"])

    # --- the reader's side

    def read(self, member: str, operation_id: str) -> dict[str, Any]:
        """Bring what one member published, or withdrew, since the last time.

        Of this same being it says what others can read, and what not and why.
        """
        if member == self.author["being_ref"]:
            served = self._one_tribe(member)
            return {
                "schema": RESULT_SCHEMA,
                "member": member,
                "state": "own",
                "reason": None if served else "not_in_one_tribe",
                **self.registry.tribe_sources(),
            }
        result: dict[str, Any] = {
            "schema": RESULT_SCHEMA,
            "member": member,
            "state": "read",
            "reason": None,
            "sources": [],
        }
        until = time.monotonic() + READ_SECONDS
        try:

            def ask(**what: Any) -> dict[str, Any]:
                return self._ask(member, until, **what)

            listed = ask(request_id=str(uuid.uuid4()))["sources"]
            if not isinstance(listed, list):
                raise NotRead("invalid_answer")
            wanted = [validate_source_selector(value) for value in listed]
            # What it had of this member and is not offered to all: a withdrawal.
            wanted += [
                held for held in self.registry.tribe_held(member) if held not in wanted
            ]
            # In another order each time: what does not fit today is not always
            # the same.
            wanted.sort(
                key=lambda row: uuid.uuid5(uuid.UUID(operation_id), row["source_id"])
            )
            pages = iter(range(PAGES))
            for selector in wanted:
                row: dict[str, Any] = {
                    **selector,
                    "state": "read",
                    "reason": None,
                    "publications": [],
                }
                result["sources"].append(row)
                try:
                    self._read_source(member, selector, operation_id, ask, pages, row)
                except (NotRead, SourceError) as error:
                    row["state"] = "not_read"
                    row["reason"] = (
                        error.reason if isinstance(error, NotRead) else error.code
                    )
        except (NotRead, SourceError) as error:
            result["state"] = "not_read"
            result["reason"] = (
                error.reason if isinstance(error, NotRead) else error.code
            )
        if any(row["state"] != "read" for row in result["sources"]):
            result["state"] = "in_part"
        return result

    def _where(self, member: str) -> tuple[str, str]:
        membership = self.directory.membership
        home = None
        if membership is not None and membership.is_member(
            self.author["being_ref"], self.tribe_ref
        ):
            home = membership.homes(self.tribe_ref).get(member)
        if home is None:
            raise NotRead("not_a_member")
        held = self.directory.held(home, self.tribe_ref)
        if held is not None:
            raise NotRead(held)
        endpoint = self.directory.route(home)
        if endpoint is None:
            raise NotRead("no_route")
        return home, endpoint

    def _read_source(
        self,
        member: str,
        selector: dict[str, str],
        operation_id: str,
        ask: Callable[..., dict[str, Any]],
        pages: Any,
        row: dict[str, Any],
    ) -> None:
        if next(pages, None) is None:
            raise NotRead("more_another_day")
        # The cursor says all that this being holds of the source: it goes only
        # when that member may know all of it.
        cursor = self.registry.tribe_cursor(
            selector, peer=member, signer=self._event_signer
        )
        request_id = str(
            uuid.uuid5(uuid.UUID(operation_id), cursor["event"]["content_hash"])
        )
        continuation = None
        while True:
            page = ask(
                request_id=request_id,
                selector=selector,
                cursor=cursor,
                continuation=continuation,
            )["page"]
            changes = self._changes(page, member, selector, request_id)
            if changes:
                preview = self.registry.incoming(page)
                landed = self.registry.pull(
                    operation_id=str(
                        uuid.uuid5(uuid.UUID(operation_id), page["bundle_hash"])
                    ),
                    bundle=page,
                    preview=preview,
                    signer=self._event_signer,
                )
                outcomes = {item["series_id"]: item for item in landed["outcomes"]}
                for change in changes:
                    outcome = outcomes[change["publication_id"]]
                    row["publications"].append(
                        {
                            **change,
                            "outcome": outcome["outcome"],
                            "reason_codes": outcome["reason_codes"],
                        }
                    )
            continuation = page["continuation"]
            if continuation is None:
                return
            if next(pages, None) is None:
                raise NotRead("more_another_day")

    @staticmethod
    def _changes(
        page: Any, member: str, selector: dict[str, str], request_id: str
    ) -> list[dict[str, Any]]:
        """What the page brings, if it answers this and is only of its author."""
        try:
            if (
                page["schema"] != "dm.source-diff-bundle/v1"
                or page["responder_me_id"] != member
                or page["request_event_id"] != request_id
                or page["selector"] != selector
            ):
                raise ValueError
            changes = []
            for item in page["items"]:
                lane = [
                    event["payload"]
                    for event in item["events"]
                    if event["payload"].get("publication_id") == item["series_id"]
                ]
                last = max(lane, key=lambda row: row["publication_sequence"])
                if item["kind"] != "publication" or last["publisher_me_id"] != member:
                    raise ValueError
                changes.append(
                    {
                        "publication_id": item["series_id"],
                        "source_uri": last["source_uri"],
                        "change": "published"
                        if last["action"] == "publish"
                        else "withdrawn",
                    }
                )
            return changes
        except (KeyError, TypeError, ValueError, AttributeError):
            raise NotRead("invalid_answer") from None

    def _ask(
        self,
        member: str,
        until: float,
        *,
        request_id: str,
        selector: dict[str, str] | None = None,
        cursor: dict[str, Any] | None = None,
        continuation: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """One request, once. What does not come is for another day.

        To whom it goes, and what it tells of this being, is looked at here: each
        time that something leaves, and not only when the reading began.
        """
        address, endpoint = self._where(member)
        if cursor is not None and not self.registry.may_tell(cursor, peer=member):
            raise NotRead("source_holds_more")
        body = {
            "schema": REQUEST_SCHEMA,
            "request_id": request_id,
            "from": self.mailbox.address,
            "to": address,
            "author": self.author,
            "tribe_ref": self.tribe_ref,
            "expires_at_ms": int(self.clock()) + REQUEST_LIFE_MS,
            "selector": selector,
            "cursor": cursor,
            "continuation": continuation,
        }
        status, value = _post(
            endpoint,
            canonical_bytes(
                {"request": body, "signature": _sign(self._sign, REQUEST_SCHEMA, body)}
            ),
            until,
        )
        if status == 404:
            # An author whose version does not have this path yet.
            raise NotRead("not_there_yet")
        if status != 200:
            code = value.get("error")
            raise NotRead(code if isinstance(code, str) else f"status_{status}")
        answer = value.get("answer")
        if (
            self.directory.address_being(address) != member
            or not isinstance(answer, dict)
            or set(answer) != {"schema", "request_id", "sources", "page"}
            or answer["schema"] != ANSWER_SCHEMA
            or answer["request_id"] != request_id
            or not _verified(
                self.directory.mailbox_key(address),
                ANSWER_SCHEMA,
                answer,
                value.get("signature"),
            )
        ):
            raise NotRead("invalid_answer")
        return cast(dict[str, Any], answer)


def _post(endpoint: str, body: bytes, until: float) -> tuple[int, dict[str, Any]]:
    """The answer whole, or why there is none."""
    parts = urlsplit(endpoint)
    left = until - time.monotonic()
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise NotRead("no_route")
    if left <= 0:
        raise NotRead("more_another_day")
    kind = (
        http.client.HTTPSConnection
        if parts.scheme == "https"
        else http.client.HTTPConnection
    )
    connection = kind(parts.hostname, parts.port, timeout=min(left, ANSWER_SECONDS))
    raw = bytearray()
    try:
        connection.request(
            "POST",
            PUBLISHED_PATH,
            body=body,
            headers={"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        while chunk := response.read1(65_536):
            raw += chunk
            if len(raw) > ANSWER_BYTES:
                raise NotRead("answer_too_large")
            if time.monotonic() > until:
                raise NotRead("more_another_day")
    except (OSError, http.client.HTTPException) as error:
        raise NotRead("no_answer") from error
    finally:
        connection.close()
    announced = response.headers.get("Content-Length")
    if announced is not None and announced != str(len(raw)):
        raise NotRead("answer_cut_short")
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError) as error:
        raise NotRead("invalid_answer") from error
    if not isinstance(value, dict):
        raise NotRead("invalid_answer")
    return response.status, value
