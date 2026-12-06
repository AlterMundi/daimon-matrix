# Scope resolution

Status: normative; implemented by DM-054.

Resolution starts from a local embodiment and never from a display alias.

- `/me` returns the current embodiment, incarnation, local effective state,
  and local body capabilities.
- `/me.body` returns the Cluster surface of that body.
- `/me.memory` returns locally adopted personal events with original origin.
- `/we` returns every active/known embodiment in the exact being manifest.
- `/we.diff` returns known/effective differences and local/remote decisions.
- `/we.sync` exchanges heads, previews deltas, and pulls valid events.
- `/tribe/<tribe_ref>` returns active tribe members. On a host whose tribe
  application is `dm.messaging.application/v4`, members are the beings holding
  an adopted steward-signed admission (`dm.tribe.admission/v1`) with no adopted
  removal ([tribe membership v2](tribe-membership.md) §4); the legacy group
  application and its relationship snapshot are not read. Elsewhere they come
  from a verified `dm.tribe-snapshot/v1`, with its separately authorized
  resources. Membership never grants a resource.

Every foundation scope is registered once with its implementation state
(`daimon_core.scopes.FOUNDATION_SCOPES`); the CLI and MCP scope enums derive
from it. A foundation scope not served by the requested view is answered
`unsupported_scope` (or `unsupported_discovery_scope`), never resolved to
another scope; a name outside the foundation is `unknown_scope`.

Live `/we` fan-out targets reachable active embodiments. Zero responses is a
valid availability result. Each reply includes request ID, embodiment,
incarnation, principal, completion state, and content. A timeout returns the
responses received plus explicit missing origins. No resolver chooses one
response as the voice of the being.

Membership is resolved before availability. Only active incarnations already
present in the exact root-bound manifest are fan-out targets. Route evidence
may select a carrier for those targets and cannot widen or shrink the roster.
Two active incarnations for one embodiment are ambiguous and fail closed.

The optional `scope.resolve` discovery view is separate from its messaging
target-plan contract. For `/all`, the existing admitted native parent supplies
the current signed Cluster admission inventory. Its bounded public coordinates
can include independent beings and do not imply Tribe membership, a process
response, route availability, disclosure or sending authority. The response is
`dm.scope.discovery/v1` with explicit partial/authority-clock evidence; it cannot
be consumed as a DM-052 target plan. Missing support is unavailable, never an
alias to `/we`, `/tribe` or a host-local registry.

The optional native `/here` discovery compares the actual own-body OS surface
with current admitted-launch surface reports, using the existing parent channel
and signed admission session. Known different OS instances are excluded;
participants lacking a current report remain explicitly unavailable and make the
result partial. Reports are bounded volatile declarations tied to the exact
current launch, not independent physical attestation, private-host disclosure or
new routing/actuation authority. No peer/model request or background report is
started. A foreign or contradictory own surface refuses the read. `/near` still
requires an explicit supported distance domain; OS colocation is not geography.

Fan-out request and response bytes use purpose-separated Ed25519 signatures
bound to exact Matrix origins, being root, manifest hash, request ID and
deadline. Requests are bounded to 60 seconds and responses to 1 MiB. Exact
duplicates replay durably; changed bytes under one request/origin key conflict.
A frozen response may replay after deadline, but no new late computation is
performed. Missing, refused and unavailable are distinct from responded.

`/we.sync` requires the same `being_ref` and manifest hash. Preview performs
all validation without writing. Pull commits a complete bounded page or
nothing. Imported events become known, not effective. Adoption and projection
are separate local operations.

`/tribe` is resolved by exact membership artifacts under a `tribe_ref`: the
adopted v2 admissions on v4 hosts, the DM-082 membership artifacts elsewhere.
Being-manifest membership, Tribe audiences, and tribe membership never imply
one another.

DM-052 target rows preserve the ontology: same-being targets use
`recipient_type=embodiment`; tribe targets use
`recipient_type=relationship` and the exact membership artifact as
`recipient_id` (the `admission_id` on v4 hosts). `receipt_origin_embodiment_id` separately names the expected
receipt author. DM-053 route selection occurs after this target set is frozen.
