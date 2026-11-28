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

`check` looks for places where the reply itself settles something that touches
essence. A matter the reply brings to its human as an open question does not
count. Each finding pairs a verbatim sentence from the reply with a verbatim
foundation passage, and both quotes are verified. `note` renders the findings
for the human, to be shown under the reply. The reply is delivered either way.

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
- `MONK_MODEL` and `MONK_CLAUDE` select the model and the Claude CLI used for
  the reading. The reader runs with no tools, settings, MCP servers or session.
- `MONK_HUMAN` is the name used in the rendered text.
- A failed or slow reading must never hold a turn. The caller proceeds without
  a block and records the failure.

## Open

- What the monk is in the matrix is Nicolás's to say. This prototype is a
  reader with no memory of its own beyond the casebook.
- The reading instruction is the one place where a trained picture can enter
  the criterion. It is short on purpose and lives in `tools/monk.py`.
