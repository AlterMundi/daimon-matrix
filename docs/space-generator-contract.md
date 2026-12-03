# Space generator contract

A daimon's space (its ship or house, rooms, stations and surfaces) is not built
by hand. It is generated, deterministically, from a hand-made style kit and the
real records of the work. If something that exists in the records does not
appear in the space, the generator is broken. This is experimental: there is no
compatibility commitment to earlier space architectures until a standard is
fixed. Previous content is archived when worth keeping, never served through a
compatibility layer.

## Inputs

1. **Style kit**, made by hand and versioned: materials, precompiled shaders,
   pieces, consoles, stations and 3D widgets, plus layout rules. Only the kit is
   hand-placed. Avatars are kept as their own assets.
2. **Real sources**, read through their owning records: topics and their state
   (see the [topic contract](topic-contract.md)), the coordination graph,
   projects, repositories and issues linked through project checkpoints (see the
   [project contract](project-contract.md)), and published A2UI surfaces at their
   exact versions. No second state is kept for the space.

## Output

A versioned scene description for an exact revision of the inputs: the same kit
revision and the same source revisions always produce the same scene. The
scene places kit pieces and binds data; it contains no hand-placed content. It
follows the house standard: a node navigation where topics lead to their rooms,
topic rooms have doors to repository rooms, and general and overview content
lives in the bridge reached from the command view. Development and publication
modes (topic contract) are views of the same scene under each person's
permissions.

Surfaces inside rooms are A2UI surfaces at their versioned contract; the scene
only places and frames them. Live state (for example an appendage of the
daimon's avatar following an active task) comes from the coordination event
log, not from regenerating the scene.

## Runtime acceptance

- One resident shell loads the kit once; entering a node changes the layout of
  already loaded pieces plus its data. Neighbouring nodes are prefetched. The
  teleport is persistent and built from the same kit.
- Measured targets, recorded against a baseline of the previous space: time to
  first frame and to a navigable scene, node-to-node navigation latency,
  teleport open latency, bytes per room (compressed textures and meshes, level
  of detail, loading per cabin).
- Coverage: every topic, project and published surface in the sources appears.
  Coherence: regenerating from the same revisions yields the same scene.

## Replacing a previous space

Only three things carry over from a previous space: the map, the avatars and
what is already generated from the records. Everything else is archived if it
is worth keeping (revision tag and asset snapshot) and is not visitable in the
new space; there is no compatibility layer for old content. Old work that should
appear again is adapted or rewritten to the current standard, so that it enters
through the records like everything else. Other daimons' spaces are regenerated
the same way, and their humans are told when it happens.
