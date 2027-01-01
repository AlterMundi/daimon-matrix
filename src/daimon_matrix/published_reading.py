"""What a member of the tribe published for it, read from its own host.

One request and one answer, over the mailbox server, that keep nothing there: no
mail, no retry, no echo, and nobody is woken. What an author published as
`tribe-shared` is read by whoever is a member at the moment of reading; the
author gives that by publishing so, and takes it away by withdrawing it
(specs/source-ancestry.md §8.2). Nothing else is served here.

Of the reader goes out who it is and which source it asks for, and nothing more.
The author says each time all that it offers, and whether that was all: only then
what the reader has and did not come is no longer offered.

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
    "continuation",
}

# What ties a page to the ones before it, and to the source it was made from.
_CHAIN = {
    "bundle_hash",
    "continuation",
    "page_hash",
    "page_index",
    "previous_page_hash",
    "responder_cursor",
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
        and all(
            body[k] is None or isinstance(body[k], dict)
            for k in ("selector", "continuation")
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
        self._serving = threading.BoundedSemaphore(READINGS)
        # And one at a time of its own: the older never closes after the newer.
        self._asking = threading.Lock()
        # Authorship of what is read comes from the authority the mailbox
        # adopted for each member: the one root of trust for both.
        registry.member_authority = directory.authority_history

    @property
    def tribe_ref(self) -> str:
        return self.directory.tribe_ref

    # --- the author's side

    def answer(
        self, raw: bytes
    ) -> tuple[int, dict[str, Any], Callable[[], bool], tuple[int, dict[str, Any]]]:
        """The answer to one request, whether it can still be given, and what is
        given if not. It writes nothing, whatever it says.

        Whoever gives it asks that last, with the answer ready to go: a reader
        removed while it was made is told nothing of it, nor why there is none.
        """
        status, value, body, signature = self._prepared(raw)
        if body is None:
            return status, value, lambda: True, DENIED
        return status, value, lambda: self._may_read(body, signature), DENIED

    def _prepared(
        self, raw: bytes
    ) -> tuple[int, dict[str, Any], dict[str, Any] | None, Any]:
        try:
            request = json.loads(raw)
        except (ValueError, RecursionError):
            request = None
        if (
            not isinstance(request, dict)
            or set(request) != {"request", "signature"}
            or not _shape(request["request"])
        ):
            return 400, {"error": "invalid_request"}, None, None
        body, signature = request["request"], request["signature"]
        if not self._may_read(body, signature):
            return *DENIED, None, None
        if not self._serving.acquire(blocking=False):
            return 503, {"error": "busy"}, body, signature
        try:
            found = self._page(body)
            # What was offered can be withdrawn while the page is made.
            if found is None or not self._stands(found):
                return *DENIED, None, None
        except SourceError as error:
            return 409, {"error": error.code}, body, signature
        finally:
            self._serving.release()
        answer = {"schema": ANSWER_SCHEMA, "request_id": body["request_id"], **found}
        value = {
            "answer": answer,
            "signature": _sign(self._sign, ANSWER_SCHEMA, answer),
        }
        if len(canonical_bytes(value)) > ANSWER_BYTES:
            return 507, {"error": "answer_too_large"}, body, signature
        return 200, value, body, signature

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
            return {"sources": offered, "page": None, "closes": False}
        try:
            selector = validate_source_selector(body["selector"])
        except SourceError:
            return None
        page = self.registry.tribe_diff(
            selector=selector,
            request_event_id=body["request_id"],
            requester_me_id=body["author"]["being_ref"],
            max_items=ITEMS,
            max_bytes=ITEM_BYTES,
            continuation=body["continuation"],
        )
        if page is None:
            return None
        # Nothing of the source is left to say after this page.
        closes = page["continuation"] is None
        return {"sources": None, "page": page, "closes": closes}

    def _stands(self, found: Mapping[str, Any]) -> bool:
        if found["page"] is not None:
            return self.registry.still_offered(found["page"])
        return bool(self.registry.tribe_sources()["sources"] == found["sources"])

    # --- the reader's side

    def read(self, member: str, operation_id: str) -> dict[str, Any]:
        """Bring what one member offers now, and see what it no longer does.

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
        if not self._asking.acquire(blocking=False):
            return {**result, "state": "not_read", "reason": "already_reading"}
        until = time.monotonic() + READ_SECONDS
        try:

            def ask(**what: Any) -> dict[str, Any]:
                return self._ask(member, until, **what)

            listed = ask(request_id=str(uuid.uuid4()))["sources"]
            if not isinstance(listed, list):
                raise NotRead("invalid_answer")
            wanted = [validate_source_selector(value) for value in listed]
            # And what it had of this member, listed today or not.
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
                    "not_offered": None,
                    "last_whole_reading_ms": None,
                }
                result["sources"].append(row)
                try:
                    try:
                        self._read_source(
                            member, selector, operation_id, ask, pages, row
                        )
                    finally:
                        row["last_whole_reading_ms"] = self.registry.last_whole_reading(
                            member, selector["source_id"]
                        )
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
        finally:
            self._asking.release()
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
        request_id = str(uuid.uuid5(uuid.UUID(operation_id), selector["source_id"]))
        offered: dict[str, str] = {}
        last: dict[str, Any] | None = None
        while last is None or last["continuation"] is not None:
            if next(pages, None) is None:
                raise NotRead("more_another_day")
            answer = ask(
                request_id=request_id,
                selector=selector,
                continuation=None if last is None else last["continuation"],
            )
            page = answer["page"]
            here = self._offered(page, member, selector, request_id)
            if (
                answer["closes"] is not (page["continuation"] is None)
                or offered.keys() & here.keys()
                or (page["page_index"], page["previous_page_hash"])
                != (
                    (0, None)
                    if last is None
                    else (last["page_index"] + 1, last["page_hash"])
                )
                or (
                    last is not None
                    and page["responder_cursor"] != last["responder_cursor"]
                )
            ):
                raise NotRead("invalid_answer")
            for outcome in self.registry.take_offered(
                page,
                operation_id=str(
                    uuid.uuid5(uuid.UUID(operation_id), page["bundle_hash"])
                ),
                signer=self._event_signer,
            ):
                row["publications"].append(
                    {
                        "publication_id": outcome["series_id"],
                        "source_uri": here[outcome["series_id"]],
                        "outcome": outcome["outcome"],
                        "reason_codes": outcome["reason_codes"],
                    }
                )
            offered |= here
            last = page
        # The author signed that this was all: what did not come, it took away.
        row["not_offered"] = self.registry.close_reading(
            selector,
            member=member,
            offered=offered.keys(),
            responder_cursor=last["responder_cursor"],
            signer=self._event_signer,
        )

    @staticmethod
    def _offered(
        page: Any, member: str, selector: dict[str, str], request_id: str
    ) -> dict[str, str]:
        """The publications of the page and their place, if it answers this and is
        only of its author."""
        try:
            if (
                page["schema"] != "dm.source-diff-bundle/v1"
                or page["responder_me_id"] != member
                or page["request_event_id"] != request_id
                or page["selector"] != selector
                or not page.keys() >= _CHAIN
            ):
                raise ValueError
            found = {}
            for item in page["items"]:
                lane = [
                    event["payload"]
                    for event in item["events"]
                    if event["payload"].get("publication_id") == item["series_id"]
                ]
                last = max(lane, key=lambda row: row["publication_sequence"])
                if (
                    item["kind"] != "publication"
                    or last["publisher_me_id"] != member
                    or last["action"] != "publish"
                ):
                    raise ValueError
                found[item["series_id"]] = last["source_uri"]
            return found
        except (KeyError, TypeError, ValueError, AttributeError):
            raise NotRead("invalid_answer") from None

    def _ask(
        self,
        member: str,
        until: float,
        *,
        request_id: str,
        selector: dict[str, str] | None = None,
        continuation: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """One request, once. What does not come is for another day.

        To whom it goes is looked at here: each time that something leaves, and
        not only when the reading began.
        """
        address, endpoint = self._where(member)
        body = {
            "schema": REQUEST_SCHEMA,
            "request_id": request_id,
            "from": self.mailbox.address,
            "to": address,
            "author": self.author,
            "tribe_ref": self.tribe_ref,
            "expires_at_ms": int(self.clock()) + REQUEST_LIFE_MS,
            "selector": selector,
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
            or set(answer) != {"schema", "request_id", "sources", "page", "closes"}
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
