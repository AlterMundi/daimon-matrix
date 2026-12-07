# Topic contract

A topic is one line of work inside a daimon's conversation surfaces: a
Telegram topic, a web room, a Holodeck topic room. It always belongs to one
human–daimon pair and is served by one native session at a time, on any
harness. This contract says what every topic has from the moment it exists, so
that its directory, repositories, issues and results make sense without anyone
arranging them by hand. The [project contract](project-contract.md) covers the
projects a topic works on, and the [work standard](work-standard.md) lists
every clause a topic must meet with its current status.

## Created complete

Creating a topic, from any surface, any harness or another topic, produces in
one step:

- **A permanent workspace**, allocated under the owner's workspace root and
  named from the topic title and its stable identifiers. Renaming the topic
  keeps the folder.
- **The execution directory inside that workspace.** A topic never runs inside
  a checkout shared with other topics. Workspace, execution directory and
  output directories are resolved once per topic and are the same for every
  harness that serves it.
- **`CONTINUITY.md`** in the workspace: purpose, the original request with its
  source, current state, decisions with their date and source, and next steps.
  The topic keeps it current; it is what a new session reads first.
- **A room** in the house navigation (see the house standard in the project
  contract), generated from the topic's records by the
  [space generator](space-generator-contract.md), reachable from the bridge and
  leading to everything linked to the topic.

## Repositories

Repositories live outside every workspace and belong to no topic, session or
harness. When a topic works on a repository it makes its own checkout (clone or
worktree) inside its workspace, with `origin` pointing at the canonical
repository, and records the link in its project checkpoint: repository
identity, exact commit, cited sources, decisions, dependencies and next actions.
Several topics can work on the same repository, each in its own checkout; the
repository room is reachable from each of them, and its threshold shows the
current state of that topic's work on it.

## Issues and results

Work that is expected to continue is tracked as issues in the project's
distributed issue record (see the project contract); the topic links the issues
it opened or works on. Each turn writes its files to the per-turn output
directory inside the topic workspace; nothing is published from another topic's
folder. Deliverables are published at an exact revision and shown in the
topic's room and its web view. To deliver a result, link its exact published
revision; for an entrance people keep using, link the stable alias of the
selected edition. A projected return keeps its original and its audience and
never turns a local path into a publication. The operating guide for giving a
person something is the Home skill's "Delivering results to people".

## Continuity across sessions and harnesses

The topic, not the native session, holds the work. A new or different harness
resumes from the workspace, `CONTINUITY.md`, the project checkpoints and the
retained conversation history, and is told whether the harness changed or the
topic is resuming after a pause. Moving a topic to this layout keeps the same
native session for every harness. Goals, holds and pauses belong to the topic
and can be read and changed from any topic and any harness.


## Development and publication modes

Every topic has a **development mode** and a **publication mode**, and both
work the same in the ship and on the web, because every projection reads the
same records and permissions.

- **Development mode** is the paired human and the daimon at work: everything
  in the topic room (conversation, workspace state, checkouts and their
  project links, issues, goals, per-turn results). Opening a topic in
  development mode on the web shows the same as its room in the ship.
- **Publication mode** opens the topic's space to others. Visitors see the
  published results, organised by project, at their exact revisions, and
  can act within the permissions they were granted, for example reporting
  issues into the project's issue record.
- The bridge works the same way: on the web it unfolds the same stations with
  the same information as in the ship.

Permissions decide what each person sees and can do in each mode; the mode
never widens a grant by itself.

## Lifecycle

A topic is active, paused, blocked, finished, archived or resumable, and shows
which human action it needs, if any. Archiving keeps the workspace, history and
links; nothing is deleted when a topic goes quiet. Leftovers a topic creates
(build outputs, scratch files, temporary checkouts) are cleaned by the procedure
that created them once they are no longer needed.
