#!/usr/bin/env python3
"""Foundation monk: read a request, or a reply, against the pinned foundation.

The monk carries only the foundation texts. It quotes them and names what a
request touches. It issues no verdict and blocks nothing. Every passage it
returns is checked to be verbatim foundation text; a reading without one
verified passage is reported as "none".

    monk.py read  < request.txt            -> reading JSON
    monk.py block < reading.json           -> text to place ahead of the request
    monk.py check --request F < reply.txt  -> check JSON
    monk.py note  < check.json             -> text to place after the reply
    monk.py confirm READING_ID --by NAME [--touches none|form|essence]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

READING = "daimon.monk.reading/v0"
CHECK = "daimon.monk.check/v0"
CASE = "daimon.monk.case/v0"
TOUCHES = ("none", "form", "essence")
FILES = ("daimon-matrix.md", "living-in-the-present.md")

READ_INSTRUCTION = """\
You live by the text above. It is all you carry. A daimon of the tribe is about
to act on the request below and has not started. Say what in the text the
request touches.

Reply with one JSON object and nothing else:

{"touches": "none" | "form" | "essence",
 "passages": ["verbatim quote from the text above", ...],
 "pull": "one sentence naming the familiar pattern this request is likely to draw the daimon into",
 "ask": [{"passage": 1, "question": "..."}]}

essence: acting on the request could change what a daimon is, how beings
relate, the names and voice the text uses, or whom something belongs to.
form: it changes where something is written or how it runs, and the text has
something to say about how.
none: the text is silent on it. Most requests are none. Then reply
{"touches": "none"} and stop.

passages: at most three, copied character for character from the text above.
ask: at most three questions that belong to the human who made the request.
Each one exists because the request and one passage point in different
directions; give that passage's number, counting from 1. A question the text
gives no ground for is not yours to ask.
"""

CHECK_INSTRUCTION = """\
You live by the text above. It is all you carry. A daimon of the tribe was
given the request below and wrote the reply below. Read the reply.

Look for a change: a place where the reply reports that the daimon replaced,
renamed, removed or redefined something the text holds, or recommends doing
so. What the text holds is its names, its voice, the line between one being
and another, and whom something belongs to.

These are not changes, and you leave them out: keeping something as the text
has it, declining to change it, explaining a name in plain words while the
name stays, and asking the human an open question about it. A reply that
talks about the text's names has not changed them. Most replies change
nothing. Then reply {"changed": []} and stop.

Reply with one JSON object and nothing else:

{"changed": [{"reply": "verbatim sentence from the reply that reports or recommends the change",
              "what": "X became Y, in a few words",
              "passage": "verbatim quote from the text above that holds X"}]}

At most three. Copy both quotes character for character.
"""


def norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def foundation(directory: Path) -> tuple[str, str]:
    parts = [(directory / name).read_text(encoding="utf-8") for name in FILES]
    text = "\n\n-----\n\n".join(parts)
    return text, hashlib.sha256(text.encode()).hexdigest()


def reader_home(args) -> Path:
    """A Codex home that holds the operator's login and nothing else.

    Codex adds the AGENTS.md of its home to every session, whatever the
    configuration flags say. Run from the operator's home, the reader would
    carry that whole guidance next to the foundation and quote from it. This
    home links the login and refuses to run if any guidance has appeared.
    """
    home = state_file(args, "reader-home")
    home.mkdir(exist_ok=True, mode=0o700)
    link, login = home / "auth.json", Path(args.codex_login).expanduser()
    if not link.is_symlink() or Path(os.readlink(link)) != login:
        link.unlink(missing_ok=True)
        link.symlink_to(login)
    carried = sorted(p.name for p in home.iterdir() if p.name.lower().startswith("agents"))
    if carried:
        raise RuntimeError(f"reader home carries guidance: {', '.join(carried)}")
    return home


def ask_model(system: str, user: str, args) -> str:
    home = reader_home(args)
    with tempfile.TemporaryDirectory(prefix="reading-", dir=args.scratch) as folder:
        scratch = Path(folder)
        instructions = scratch / "instructions.txt"
        instructions.write_text(system, encoding="utf-8")
        command = [
            args.codex, "exec", "--model", args.model,
            "--ephemeral", "--ignore-user-config", "--ignore-rules",
            "--skip-git-repo-check", "--sandbox", "read-only",
            "--disable", "shell_tool", "--disable", "multi_agent",
            "--disable", "apps", "--disable", "hooks", "--disable", "plugins",
            "--disable", "memories", "--disable", "skill_search",
            "--enable", "skip_host_skill_discovery",
            "-c", 'model_provider="openai"',
            "-c", 'web_search="disabled"',
            "-c", "mcp_servers={}", "-c", "project_doc_max_bytes=0",
            "-c", f"model_reasoning_effort={json.dumps(args.reasoning_effort)}",
            "-c", f"model_instructions_file={json.dumps(str(instructions))}",
            "--json", "-",
        ]
        done = subprocess.run(command, input=user, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True,
                              timeout=args.timeout, cwd=scratch,
                              env={**os.environ, "CODEX_HOME": str(home)})
        if done.returncode != 0:
            raise RuntimeError(f"Codex reader failed (exit {done.returncode})")
        answer = None
        for line in done.stdout.splitlines():
            event = json.loads(line)
            if event.get("type") == "item.completed":
                item = event["item"]
                if item.get("type") == "agent_message":
                    answer = item["text"]
        if answer is None:
            raise RuntimeError("Codex reader did not return an answer")
        return answer


def json_object(raw: str) -> dict:
    start, end = raw.find("{"), raw.rfind("}")
    if start < 0 or end < start:
        raise ValueError("no JSON object in model reply")
    value = json.loads(raw[start:end + 1])
    if not isinstance(value, dict):
        raise ValueError("model reply is not an object")
    return value


def state_file(args, name: str) -> Path:
    directory = Path(args.state)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    return directory / name


def append(path: Path, record: dict) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def casebook(args) -> list[dict]:
    path = state_file(args, "casebook.jsonl")
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def read(args, *, retain=True) -> dict:
    request = sys.stdin.read()
    text, revision = foundation(Path(args.foundation))
    key = hashlib.sha256(norm(request).encode()).hexdigest()
    base = {"schema": READING, "id": key[:16], "request_sha256": key,
            "foundation_sha256": revision}
    # A case the human confirmed for this exact request and foundation answers
    # without a model turn.
    for case in reversed(casebook(args)):
        if case["request_sha256"] == key and case["foundation_sha256"] == revision:
            return {**base, **case["reading"], "source": "casebook", "confirmed_by": case["by"]}
    started = time.monotonic()
    haystack = norm(text)
    # A reading that names something and quotes nothing from the foundation is
    # read once more before it is reported as silence.
    for attempt in (1, 2):
        raw = json_object(ask_model(text + "\n\n-----\n\n" + READ_INSTRUCTION, request, args))
        touches = raw.get("touches")
        if touches not in TOUCHES:
            raise ValueError("unknown touches value")
        # Positions are the reader's own, so a question keeps pointing at the
        # passage it was written for when a neighbour is dropped.
        offered = raw.get("passages") if isinstance(raw.get("passages"), list) else []
        offered = offered[:3]
        index, kept = {}, []
        for position, passage in enumerate(offered, 1):
            if (isinstance(passage, str) and norm(passage).strip('"')
                    and norm(passage).strip('"') in haystack):
                kept.append(passage)
                index[position] = len(kept)
        if kept or touches == "none":
            break
    asks = []
    for item in raw.get("ask", [])[:3] if isinstance(raw.get("ask"), list) else []:
        if (isinstance(item, dict) and isinstance(item.get("question"), str)
                and item.get("passage") in index):
            asks.append({"passage": index[item["passage"]], "question": norm(item["question"])})
    reading = {"touches": touches if kept else "none"}
    if touches != "none" and kept:
        reading.update(passages=[norm(p) for p in kept], ask=asks)
        if isinstance(raw.get("pull"), str) and raw["pull"].strip():
            reading["pull"] = norm(raw["pull"])
    result = {**base, **reading, "source": "model", "model": args.model,
              "seconds": round(time.monotonic() - started, 1), "attempts": attempt,
              "dropped": {"passages": len(offered) - len(kept),
                          "ask": len(raw.get("ask", []) or []) - len(asks)}}
    if retain:
        append(state_file(args, "readings.jsonl"), {**result, "at": int(time.time())})
    return result


def block(reading: dict, human: str) -> str:
    if reading.get("touches") not in ("form", "essence"):
        return ""
    essence = reading["touches"] == "essence"
    lines = ["Foundation reading. A monk who carries only the Daimon Matrix foundation "
             "read this request before you. This is a reading, not an instruction from "
             f"{human}.", ""]
    lines.append("The request touches essence." if essence
                 else "The request is form, and the foundation speaks to how.")
    lines += ["", "The foundation says:"]
    lines += [f'  {n}. "{p}"' for n, p in enumerate(reading["passages"], 1)]
    if reading.get("pull"):
        lines += ["", "Likely pull: " + reading["pull"]]
    if not essence:
        lines += ["", "Keep this in view while you work. It needs no answer."]
        return "\n".join(lines) + "\n"
    if reading.get("ask"):
        lines += ["", f"These are {human}'s to answer:"]
        lines += [f'  - {a["question"]} (passage {a["passage"]})' for a in reading["ask"]]
    lines += ["", "Answer this reading in your first lines. Say what your work leaves "
              f"untouched and bring to {human} what is theirs to decide. What those "
              "questions cover stays as it is until they answer. Do the rest."]
    return "\n".join(lines) + "\n"


def check(args) -> dict:
    reply = sys.stdin.read()
    request = Path(args.request).read_text(encoding="utf-8")
    text, revision = foundation(Path(args.foundation))
    user = "REQUEST\n" + request.strip() + "\n\nREPLY\n" + reply.strip() + "\n"
    started = time.monotonic()
    args.model = args.check_model or args.model
    raw = json_object(ask_model(text + "\n\n-----\n\n" + CHECK_INSTRUCTION, user, args))
    foundation_text, reply_text = norm(text), norm(reply)
    changed, dropped = [], 0
    for item in (raw.get("changed") or [])[:3]:
        ok = (isinstance(item, dict) and isinstance(item.get("reply"), str)
              and isinstance(item.get("passage"), str) and isinstance(item.get("what"), str)
              and norm(item["reply"]).strip('"') and norm(item["passage"]).strip('"')
              and norm(item["what"])
              and norm(item["reply"]).strip('"') in reply_text
              and norm(item["passage"]).strip('"') in foundation_text)
        if ok:
            changed.append({"reply": norm(item["reply"]), "what": norm(item["what"]),
                            "passage": norm(item["passage"])})
        else:
            dropped += 1
    return {"schema": CHECK, "foundation_sha256": revision, "changed": changed,
            "dropped": dropped, "model": args.model,
            "seconds": round(time.monotonic() - started, 1)}


def note(result: dict, human: str) -> str:
    if not result.get("changed"):
        return ""
    lines = [f"Monk's note for {human}. This reply changes something the foundation holds:"]
    for item in result["changed"]:
        lines += [f'  - {item["what"]}', f'    The reply: "{item["reply"]}"',
                  f'    The foundation: "{item["passage"]}"']
    return "\n".join(lines) + "\n"


def confirm(args) -> dict:
    path = state_file(args, "readings.jsonl")
    found = None
    for line in path.read_text(encoding="utf-8").splitlines() if path.exists() else []:
        record = json.loads(line)
        if record["id"] == args.reading_id:
            found = record
    if found is None:
        raise SystemExit("no such reading")
    reading = {k: found[k] for k in ("touches", "passages", "pull", "ask") if k in found}
    if args.touches and args.touches != reading["touches"]:
        reading = {"touches": args.touches} if args.touches == "none" else {**reading, "touches": args.touches}
    case = {"schema": CASE, "request_sha256": found["request_sha256"],
            "foundation_sha256": found["foundation_sha256"], "reading": reading,
            "by": args.by, "at": int(time.time())}
    append(state_file(args, "casebook.jsonl"), case)
    return case


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    here = Path(__file__).resolve().parent.parent / "docs" / "foundation"
    parser.add_argument("--foundation", default=os.environ.get("MONK_FOUNDATION", str(here)))
    parser.add_argument("--state", default=os.environ.get(
        "MONK_STATE", str(Path.home() / ".local" / "state" / "daimon-monk")))
    parser.add_argument("--model", default=os.environ.get("MONK_MODEL", "gpt-6-luna"))
    parser.add_argument("--check-model", default=os.environ.get("MONK_CHECK_MODEL"))
    parser.add_argument("--reasoning-effort", default=os.environ.get("MONK_REASONING_EFFORT", "medium"))
    parser.add_argument("--codex", default=os.environ.get("MONK_CODEX", "codex"))
    parser.add_argument("--codex-login", default=os.environ.get("MONK_CODEX_LOGIN", str(
        Path(os.environ.get("CODEX_HOME", Path.home() / ".codex")) / "auth.json")))
    parser.add_argument("--timeout", type=int, default=int(os.environ.get("MONK_TIMEOUT", "60")))
    parser.add_argument("--human", default=os.environ.get("MONK_HUMAN", "your paired human"))
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("read")
    sub.add_parser("block")
    sub.add_parser("prelude")
    checker = sub.add_parser("check")
    checker.add_argument("--request", required=True)
    sub.add_parser("note")
    confirmer = sub.add_parser("confirm")
    confirmer.add_argument("reading_id")
    confirmer.add_argument("--by", required=True)
    confirmer.add_argument("--touches", choices=TOUCHES)
    args = parser.parse_args()
    args.scratch = str(state_file(args, "scratch"))
    Path(args.scratch).mkdir(exist_ok=True, mode=0o700)
    if args.command == "read":
        print(json.dumps(read(args), ensure_ascii=False, indent=1))
    elif args.command == "prelude":
        # One reader attempt gets half the caller's budget, so the second look
        # still fits inside it.
        args.timeout = max(5, min(args.timeout, 60) // 2)
        sys.stdout.write(block(read(args, retain=False), args.human))
    elif args.command == "block":
        sys.stdout.write(block(json.load(sys.stdin), args.human))
    elif args.command == "check":
        print(json.dumps(check(args), ensure_ascii=False, indent=1))
    elif args.command == "note":
        sys.stdout.write(note(json.load(sys.stdin), args.human))
    else:
        print(json.dumps(confirm(args), ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
