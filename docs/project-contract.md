# Daimon technical project contract

## Default project workflow

When a person starts work expected to continue, the daimon creates or reuses
a project linked to the current topic. It creates or reuses the project's Git
repositories and issue tracker, then records the first actionable work in
issues. This applies to software, games, stories, designs and other creative
work. The person can start by describing or playing with the idea in their
usual surface. The daimon handles project setup as part of making the thing.

Keep the project's issues in its own distributed work record
([`specs/work-record.md`](../specs/work-record.md)), with stable identifiers,
state and references an authorized collaborator can recover with or without a
forge account. Keep one authoritative record for each item. A Questbook card can show and act on a linked issue;
its issue status comes from that issue's writer. Cards can also own quests
whose state belongs to the shared board. Keep a short conversation or a
one-off answer in the topic without requiring a project.

Make each useful deliverable available at its exact published revision in
the room's Holodeck projection and through an authorized web link. Use the
appropriate existing viewer or app on the web. For a playable game or place
that Holodeck supports, the room opens the experience directly. Other
deliverables can open from a room's table or project link in their
appropriate viewer. Both surfaces resolve the same project release and its
current audience. Keep the selected published revision available when
later work is still a draft.

## Preserve the work in Git

Use a Git repository for work that is expected to continue. Link the repository
from the conversation doing the work. Use an existing repo when the proposal
extends a project. For a new project, initialize Git where the work will live
and commit the first useful revision. Local Git works with any participant.
When the project is shared, use a remote reachable by its participants and an
accessible view for people who do not use Git. Keep large project sources in
their supported durable storage and commit stable references where needed.

### Repository and revision binding

Use the topic's existing Gateway workspace binding to find its permanent
folder. A project checkout is an explicit selection within or alongside that
folder. An existing Git root is reused with its own history. For new work,
initialize only the selected project directory and commit the first useful
files. Stage only changes belonging to that iteration. An existing repository,
index, or uncommitted change remains part of the operator's working state.

A topic can link to multiple projects, a project can have multiple repositories,
and the same project can appear in more than one topic. Keep logical topic,
project, repository, and checkout identities distinct. Adding a repository or
advancing its revision must preserve the other links in the topic.

Each durable link records the project and repository identities, the authorized
repository locator, and the full Git commit object ID. A local checkout is a
per-workspace resolution of that locator. List and resolve links through their
current audiences. Page the catalog and select what a cold start needs without
limiting which projects or repositories can remain linked. A branch name helps navigation. The commit
identifies the revision under review. An inaccessible locator, unborn
repository or missing commit leaves the reference unresolved. A local
repository is a valid project. When collaboration spans hosts, use a cloneable
remote reachable by the authorized participants.

The first test uses a readable non-code project, a local Git remote, and two
independent workspace directories. Both sides resolve the same project commit
after one workspace moves. Returning to the first workspace leaves its local
changes intact. Repeated observation produces the same revision without a new
commit, network write or model call.

For a new checkout, obtain the current permanent workspace claim through
Gateway and run
`python tools/prepare_project_git.py WORKSPACE CLAIM CHECKOUT REPOSITORY_UUID`.
Choose a new child directory and keep the repository UUID to repeat the
operation. The helper initializes an empty local repository and returns its
locator. For a shared filesystem, add `--shared-root DIRECTORY` to select an
existing authorized setgid, group-writable directory. The helper initializes
or reuses the bare repository for that UUID and clones it into the selected
workspace. All collaborators using this route need access to the same
absolute mount. The helper inherits the mount's group, checks the workspace
marker and refuses a different repository at the selected path. It never
stages project files. On Linux and macOS it prepares and checks Git directories
before publishing them atomically without replacing an existing directory.
If checkout preparation fails after the bare repository is published, use
the same UUID to continue with the retained repository. A process killed
during preparation may leave a hidden staging directory. The ordinary
project path is never assigned to that incomplete directory.
Use ordinary Git to commit the first useful files and, if shared, push the
first revision. On a filesystem where Git requires
explicit trust for a collaborator-owned bare repository, use its exact
authorized path with `git -c safe.directory=/path/to/repository.git` for the
Git operation. To recover an existing checkout, pass
`--origin ORIGIN --commit COMMIT` with its retained repository UUID. For
an `ssh://` origin also pass the operator's existing pinned
`--known-hosts FILE`. The helper verifies the full commit before publishing
a new checkout. A repeat verifies the existing origin and commit locally and
keeps its branch, HEAD, index and drafts. Use ordinary Git for other authorized
transports. The helper does not create service access or edit an existing
checkout's Git configuration.

Use `python tools/verify_project_git.py REPO COMMIT`
on the already authorized checkout. The probe only verifies the exact local
Git object and reports whether the checkout's HEAD is at that commit. Use
that distinction during cold recovery: an older checkpoint commit may be
available while the checkout contains a later or separate line of work.
The probe leaves the checkout and index alone. Gateway remains responsible
for the topic binding, access to the referenced source and publishing a
checkpoint revision. For a checkout prepared with a `git:local:UUID` locator,
add `--local-repository UUID` using the UUID from the selected link. The
probe checks the same repository marker used by the preparation helper.
A matching commit in a checkout with a different local identity cannot
resolve the link.

The project records its purpose, how to open or run it, and the next action
when that would let someone else continue. Use shared cards when there is
work to coordinate. Record decisions and meaningful changes where future
collaborators can retrieve them from the project and conversation. Reuse the
topic checkpoint and existing receipts to recover after a harness change.

For the Git-linked Questbook pilot, run
`python tools/verify_questbook_checkout.py CHECKOUT PROJECT_RECORD ORIGINAL_RECEIPT`
from the receiving body's existing own-native access. The private project
record supplies its project/repository IDs, origin and exact commit. The
probe checks the checkout and re-reads the original receipt and current
card through the installed Holodeck command. It reports a later card
revision separately and indicates whether the original Git link is still
current. A mismatched origin or receipt fails even when the commit ID
matches. This read dispatches no work and does not replay a card action.
It checks the recovered project state; native startup and prior dispatch
accounting are still verified through Gateway's receipts.

## Give every project its map

A project is created with a `NORTE.md` at the root of its repository, in the
first commit. It is the project's map: what the project is for, where it goes
and in what order, what closes each step, what it is not and who decides. A
project that already keeps its direction in a roadmap or vision document makes
`NORTE.md` a short pointer to it, without copying its content.

The map belongs to the project. Keep it out of a being's identity folder and
out of another project's files. The project's `AGENTS.md`, when it has one,
asks readers to read `NORTE.md` before planning, reviewing or ruling.

When the direction has not been stated yet, create the file as a placeholder.
Its first line after the title is exactly `STATUS: TO BE COMPLETED`, whatever
language the rest uses, followed by the empty headings:

```markdown
# NORTE

STATUS: TO BE COMPLETED

Until this map is completed, an arbiter must declare the gap and must not
assume that a change is aligned. Only the project's people complete it.

## What it is for

## Where it goes, in order

## What closes each step

## What it is not

## Who decides
```

Only the project's people complete it. A daimon can write down what they
decide, and never infers a direction, a priority or a decision from the code.
Remove the status line when the map is complete.

### The project's guide

A project's guide is `AGENTS.md`, `NORTE.md` and the relative Markdown links of
`NORTE.md`'s governing content. The relative links of a `NORTE.md` are the list
of the project's guide: besides those two files, only what `NORTE.md` or a
section it names links belongs to it. The governing content is `NORTE.md`
itself and each section it names.

- `[text](path)` names a file, or a directory, which means every file under it.
  The path is relative to the document that has the link, with a space written
  as `%20`.
- `[text](path#section)` names the governing section of a larger document, by
  the anchor of a heading that appears once in it. The relative links inside
  that section belong to the guide too. Each names a whole file or directory:
  an anchor in it selects nothing and its own links are not followed. Links in
  the rest of the document that has the governing section, in a file named
  without a section or in `AGENTS.md` do not.

All of it is read as data, at one commit of its repository. Each file is a
regular UTF-8 text file inside the repository; a symbolic link is not followed.
The size is bounded: at most 512 KiB a file, 200 files a directory and 40
relative links a document. The files of a directory follow the same rules. A
reader with less room gives the governing content first and says what it left
out.

A link only makes a file part of what is read. It grants no permission, runs
nothing and does not reach other repositories.

When a project has several repositories, one holds the map. The `NORTE.md` of
each of the others names the owning repository and the path with the full link
to the file, such as
`[the map](https://github.com/OWNER/REPOSITORY/blob/main/NORTE.md)`. That
pointer tells a person or a daimon where the map is, and a reader does not
follow it. For a reader, a map kept in another repository is named in the
owner's list of projects, the one the owner of a host keeps: the entry of the
project names the listed project that has the map. The guide is then the
project's own files and that project's guide, each at its own commit. A map
that only points back to itself, directly or through another repository, states
nothing.

### Check the maps

Run `python tools/check_project_norte.py REPOSITORY...` to know which
repositories have a written map. It reads only `NORTE.md` at the root of each
one, at `HEAD`. After a fetch, add `--ref origin/HEAD` to read the remote
default branch instead of the local checkout. It lists each repository once:

- `missing`: it has no `NORTE.md`, or that name is not a regular file;
- `to_be_completed`: it has the placeholder's status, or neither text of its
  own nor links;
- `pointer`: it has links and no text of its own;
- `written`: it has text of its own.

Text of its own is a section after the title with at least three words in plain
sentences and no link, code, table or HTML in it or in the sections below it. A
plain sentence is a line, with or without a list marker, that has only words,
numbers, emphasis and ordinary punctuation. An indented line or a quotation is
none, and a web address, a path or a file name counts as a link. What stands
directly under the title does not count, so write a pointer there, without
sections, and write a map in sections. In doubt a map is not written.

It exits 0 only when every map is written, 1 when any is not and 2 when a
repository cannot be read. It follows no link, so a pointer never counts as
written, whatever it points to. It does not check the form of the guide, which
belongs to whoever delivers it, or whether a written map is right.

## Make project state usable from tools and surfaces

Represent project data with stable IDs and enough structure for a daimon to
read the relevant state and take useful actions programmatically. A document
may expose sections and edits. A game may expose scenes, objects, rules and
supported actions. Keep the state and validation with the application that
owns the project. Associate edits with the actual actor and revision.

Project an appropriate interface for the person through A2UI. The surface's
component tree, selection and drafts have their own view state. Controls use
the same project operations as programmatic tools, so changing surfaces keeps
the target and the work consistent. Routine rendering, data reads and actions
can go directly through the project operations. Use model turns for design,
interpretation and novel work. Start with the smallest useful state and
surface, and extend them as the project develops.

## Enter a topic as a room

In Holodeck, represent a Matrix topic as a room where people and daimons can
return to the work. Bind the room to the existing logical topic. Entering it
situates the current conversation and work in that topic with the visitor's
current access. Room decoration and position belong to Holodeck. Topic history,
checkpoints and project links retain their existing authorities and identities.
Holodeck's topic explorer is available from the ordinary entrance, including
when a daimon has no house. It lists the visitor's current accessible topics.
Choosing one opens its default virtual room. Derive that room from the existing
topic, its authorized project links and the maintained default layout and
workflow. Show conversation and the current state of the work, with project
doors, worktables and the questbook as the available work calls for them. An
empty topic is usable for conversation and gains project surfaces as links and
shared work are recorded. Reads and ordinary updates use those existing
records without a setup step or an extra model turn.

A house, a custom layout or a handcrafted topic space is optional. Apply such
customizations to the presentation of the same logical topic and work. A
visitor can still find the topic through the explorer and use the default
presentation when a custom room has not been configured.

### Conversation and visible work in the room

Entering a topic room keeps our general conversation as the default. The
same CompAII avatar can accompany the person into the room. Freeze the current
topic identity and relevant place or selection with each intervention at
intake. The general conversation receives the original once with that
attributed context. The room independently shows the daimon's work in that
topic, including current activity, available results and pending questions
the visitor may see and answer. These are projections of retained sources.
Represent the same being at work in different conversations, with activity
and attention grounded in observed state.

Offer an explicit way to talk directly to the topic while staying in the
room. The canonical Conversation view then shows that topic's history and
routes input to it. Indicate the active recipient in the composer and in the
room. The general conversation avatar can step aside, disappear or visibly
yield the floor. The visual choice can vary with the layout. Keep a clear
way back to general Conversation while staying situated.

Moving between rooms can change the current context. A submitted original
keeps its captured audience, destination and source references. Preserve
drafts and in-flight receipts across the transition. Leaving direct mode or
the room can offer a return to our general conversation with an optional
handoff. A person can say what they want to bring back or select an attributed
update. If automatic handoffs are explicitly configured, use the same
attributed return path and preserve its audience. Movement itself has no
send, approval or model effect.

Arrange the room around what participants do with its linked projects. A door
can lead to a game's world, a walkable design or another substantial project
experience. A worktable can open a project at its selected revision or bring
several linked projects together for comparison or composition. A questbook
shows shared missions and opens work at the relevant project or place. These
are options the host can combine. The same project can appear in different
rooms through its existing link and writer. A table may keep its own selection
or drafts. A committed edit still targets the actual project and its revision.

Resolve each link against the visitor's access before showing or opening it.
Admission to a room does not grant access to every linked project. Reuse the
same typed project actions in the room, in a project space and in non-spatial
clients. Changing the room layout or switching harnesses preserves the topic
and its work.

## Let the person create through the medium

For a playable game or place, prefer Holodeck as the primary projection when
it supports the experience. A child proposing a game can sketch the rules in
conversation, enter a playable prototype and point to what should change.
The daimon can act on the same scene and selection using project tools. A2UI
can project choices, a playtest panel or a scene inspector in that context.
The repo preserves the rules, source and references needed to resume with
another body. The child's ordinary experience is to invent and play the game.

The portability roadmap (kept in the private planning record) defines how to qualify shared
cards, topic checkpoints and cold recovery using a real project. Start with
these defaults for new work and prove the shared workflow in the pilot before
changing existing project writers or moving existing workspaces.


## Topic workspaces and repositories

The [topic contract](topic-contract.md) is the full definition; this section
summarises it.

Each topic has one permanent workspace allocated by Gateway. Its execution
directory and its per-turn output directories live inside that workspace and
are resolved once per topic, never pointing at a shared checkout. Repositories
live outside every workspace: the canonical repository belongs to no session or
harness and keeps its own branches, remotes and history. A topic that works on
a repository makes its own checkout inside its workspace whose origin is the
canonical repository, and records the link with the project checkpoint (exact
commit, cited sources, decisions, dependencies and next actions). Two topics
never write the same checkout. Moving a topic to this layout keeps the same
native session for every harness.

## Issues are distributed like Git

Issues are not a secondary actor. Like Git, they are distributed: two
authorized collaborators can recover the open issues, their discussions and
their commit links without a forge or the original server. Offline work
reconciles later with stable identifiers and explicit conflicts, and a
generated state summary is derived from that history. A forge such as GitHub
mirrors only the repository; issues live in the project's record and are not
mirrored to it.

## House standard

Every daimon has a house that exists and works without anyone asking for it.
It gets a random, creative icon when it is created; inside it is larger than
outside. Everything is reachable through one standard navigation by nodes:
nodes are topics, and each topic room leads to everything linked to that topic,
such as repositories, projects and deliverables. Topic rooms have doors to
repository rooms, and the same repository room can be reached from several
topics. Before entering, the threshold shows the useful current state of this
topic's work on that repository. General, cross-topic and overview content
lives in the control room, the bridge, reached from the command view.

Each daimon may create its own skins; by default every house uses the default
skin and stays fully functional. Daimons deploy results there and work with
their humans there. The house's public space on the web is
`<daimon>.dmn.homes`: the command view is the default for the paired human
and the public contents view is the default for everyone else.
