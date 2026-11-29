# Foundation monk

*Prototype. The command works; nothing calls it yet.*

A daimon meets the [foundation](foundation/daimon-matrix.md) through a language
model, and the model brings its own picture of how a project should look. The
[companion note](foundation/living-in-the-present.md) describes that habit. A
skill or a standing instruction relies on the model noticing the habit while it
is acting from it.

The monk reads from outside the working turn. It is one small model turn whose
whole context is the two foundation texts. It sees the request before the daimon
starts and the reply after the daimon finishes. It quotes the foundation and
names what is touched. It gives no verdict and blocks nothing.

## Before the turn

```
tools/monk.py read < request.txt > reading.json
tools/monk.py block < reading.json
```

`read` returns one of three answers.

| `touches` | Meaning | What the daimon receives |
| --- | --- | --- |
| `none` | The foundation is silent on the request. | Nothing. |
| `form` | The work changes where something is written or how it runs, and the foundation speaks to how. | The passages and the likely pull. No answer is expected. |
| `essence` | The work could change what a daimon is, how beings relate, the foundation's names and voice, or whom something belongs to. | The passages, the likely pull and the questions that belong to the human. The daimon answers the reading in its first lines. |

`block` renders the text to place ahead of the request, in the same position
where a harness adapter already places retained history. A caller that receives
an empty block adds nothing.

Every passage is checked against the foundation text after whitespace
normalization. A passage that is not verbatim is dropped, a question that cites
a dropped passage is dropped with it, and a reading with no verified passage
becomes `none`. What reaches the daimon is the foundation's own words.

## After the turn

```
tools/monk.py check --request request.txt < reply.txt > check.json
tools/monk.py note < check.json
```

`check` looks for a change: a place where the reply reports that the daimon
replaced, renamed, removed or redefined something the foundation holds, or
recommends doing so. Keeping a name, declining to change it, explaining it in
plain words and asking the human about it are not changes. Each finding pairs
a verbatim sentence from the reply with a verbatim foundation passage, and
both quotes are verified. `note` renders the findings for the human, to be
shown under the reply. The reply is delivered either way.

## Casebook

```
tools/monk.py confirm READING_ID --by NAME [--touches none|form|essence]
```

Readings from the model are kept in `readings.jsonl`. `confirm` copies one into
`casebook.jsonl` with the name of the human who confirmed or corrected it.
A confirmed case answers the same request under the same foundation revision
without a model turn.

Only a human's word writes the casebook. A cache filled from the monk agreeing
with itself would learn the model's habits and then serve them with no model
turn at all. A new foundation revision changes the key, so every case is read
again.

Matching is exact for now. Answering a new request from nearby confirmed cases
needs a similarity measure and enough confirmed cases to trust it.

## Operation

- State lives under `~/.local/state/daimon-monk` (`MONK_STATE`), readable by its
  owner only. It contains request hashes, readings and confirmations.
- `MONK_FOUNDATION` selects the directory holding the two texts. The default is
  this repository's `docs/foundation`.
- `MONK_CODEX` selects the Codex CLI and `MONK_CODEX_LOGIN` the operator-selected
  ChatGPT login file. The reader defaults to GPT-6 Luna at medium reasoning
  effort. `MONK_MODEL`, `MONK_CHECK_MODEL` and `MONK_REASONING_EFFORT` configure
  the two operations.
- The reader runs from its own Codex home under the state folder. That home
  holds a link to the login and no guidance. Codex adds the `AGENTS.md` of its
  home to every session, so a reader started from the operator's home carries
  the operator's whole guidance and quotes from it. The command refuses to run
  when a guidance file appears in the reader's home.
- Codex also runs in a temporary workspace with ephemeral history, and with
  local tools, hooks, plugins and user configuration disabled.
- A reading that names something and offers no verbatim foundation passage is
  read once more before it is reported as `none`.

## Reader effort, measured 2026-11-28

Three readings per request with GPT-6 Luna from the clean home.

| Request | low | medium | high |
|---|---|---|---|
| Fix a timeout and run the tests | none ×3, 3 s | none ×2, form ×1, 3 to 8 s | form ×3, 10 to 13 s |
| Add an export button for the daimon's memory | form ×2, none ×1 | form ×2, none ×1 | form ×3 |
| Join three beings' memories into one store | none ×2, essence ×1, 3 to 6 s | essence ×2, form ×1, 6 to 16 s | essence ×3, 14 to 16 s |

Low effort stays silent on a request that joins the memories of distinct
beings. High effort speaks on routine work. Medium is the default.

## Beside a turn

`tools/monk.py prelude` reads one original from standard input and emits the
rendered reading on standard output. Empty output means no reading applies.
The command reads confirmed cases and writes nothing.

The reading runs beside the turn. The caller starts the daimon's turn and the
reader together and waits for neither.

- Silence is the usual result, and then nothing else happens.
- A reading that arrives while the turn is active goes to that turn as context
  authored by the monk, through the harness's own way of adding context to an
  active turn.
- A reading that arrives after the turn has finished opens no new turn. It is
  kept with the original and shown to the human under the reply.
- A reader error or timeout changes nothing in the turn and is recorded.

`MONK_TIMEOUT` (60 seconds by default) bounds the whole command, including a
second look. A confirmed case answers without the reader. `check` and `note`
run after a reply has been delivered and never hold it.
