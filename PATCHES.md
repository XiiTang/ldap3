# Runtime-supplied transport and bounded LDAP driver

Base: upstream `inejge/ldap3` tag `v0.12.1`, commit
`1107b192bb12783d8727025a77aeec079612afad` (full upstream history retained). Branch: `boundless`.

The bounded raw handle uses the existing `LdapConnAsync` driver, codec and
identifier allocator. Runtime supplies an already authorized transport and owns
DNS, proxy policy, TLS, credentials, cancellation and task joining. Library
features used by Runtime disable all default socket/TLS selection features.
There is no reconnect, referral traversal, replay or implicit Unbind in this path.

Changes:

- **Typed BER processing refusal.** The bounded decoder distinguishes depth,
  node count and allocation refusals from syntax errors. The LDAP response
  decoder attaches the effective limit to its I/O error. Nonminimal high-tag
  forms remain malformed BER. Upstream's BER parser reports none of these
  Boundless budgets. Regression:
  `bounded_tree_reports_the_limit_and_rejects_nonminimal_tags`.

- `RawHandle::dispatch` reports exhausted ordinary response slots with a typed
  `OutstandingLimit` carrying `maximum_outstanding`, inside its `WouldBlock`
  error. A peer withholding final responses can otherwise retain unbounded
  correlation state. Request-byte exhaustion retains its separate byte-budget
  path; no-response controls still need no ordinary slot. Regression:
  `shared_capacity_survives_dropped_receipts_and_reverse_order_responses`
  checks the shared-clone refusal and admission after a confirmed result.
- Supplied asynchronous streams and explicit idle-stream recovery for STARTTLS.
  Buffered plaintext, queued requests and outstanding operations prevent recovery.
- Independent physical reads and writes in the existing connection driver.
  Blocked outgoing data cannot pause response parsing. Closing drops both halves.
- Raw response evidence with unknown numeric results, binary controls and exact
  frame bytes. Unknown controls are not discarded. Response kind and ID are
  correlated by the library; explicit Abandon preserves late replies.
- Shared limits for outstanding/queued requests, retained request allocations,
  response items and retained response bytes, across handle clones. Dropping a
  dispatch receipt does not cancel or release a queued operation. A retained
  delivered response continues to consume its byte permit. A response that
  exceeds the byte limit on its own ends the connection. For a response
  that fits, the driver pauses reads while it waits for a queue slot and
  enough byte permits. The writer continues independently.
- Physical write receipts, per-dispatch status and memory reservation
  observations. The unused aggregate `RawHandle::outcome_unknown` observation
  and its otherwise unused completion-map status field were removed: only fork
  tests used it. `was_dispatched`, write receipts, `RawEvent::confirm`, identifier
  leases and permit accounting remain. Tests assert confirmation/admission via
  outstanding capacity, no-send receipts and per-dispatch status instead.
- The existing lber parser checks frame, depth, node and allocation limits before
  allocation and validates envelope/controls without panic. Incomplete inner BER
  inside a complete frame fails immediately. The same encoder writes directly to
  its destination instead of making a nested copy for every enclosing sequence;
  outgoing primitive buffers and driver write buffers are erased on release.
- `RawHandle::forget` abandons an outstanding search and, once its Abandon is
  written, frees the search's identifier and outstanding slot, as ldapts
  forgets an abandoned message. RFC 4511 section 4.11 has the server send
  nothing more for it, so an Abandon through `submit`, which keeps the
  operation for a late reply, held its slot for the connection's life. A
  response for an identifier issued and no longer outstanding is discarded; one
  never issued still ends the driver. Only a search is forgotten, since an
  update's outcome would be lost. Regression:
  `forgetting_a_search_frees_its_slot_and_discards_what_still_arrives`.
- Shared operation/filter constructors used by both the upstream high-level
  methods and Runtime's binary DTO conversion. No second operation encoder or
  response-routing implementation is maintained by Runtime.

Verification covers the upstream library tests, the existing lber tests,
`runtime_codec` and `runtime_driver`, with default features and Runtime's
`--no-default-features` selection. IMAPipe separately exercises real isolated
OpenLDAP plus frozen-authentication, cancellation and public interpreter routes.
This patch does not establish complete LDAP authentication, OS TLS/mTLS or all
native-platform acceptance; those remain in IMAPipe's acceptance matrix.

## No-response control admission and search cleanup

`Driver::register` is the sole write-admission point: a completed request or an
already flushed Abandon suppresses another packet. `RawWrite` distinguishes a
physical write from no send; decoding a final response still does not confirm its
semantic result. Only the caller's `RawEvent::confirm` does that. Explicit Abandon
retains late replies and the original outstanding slot. Forget removes the route
and slot after the first successful Abandon, or immediately if it was already
written or the final response was decoded. A retained terminal event still owns
its response bytes and identifier lease, but cannot keep an explicitly forgotten
search's outstanding slot. `Driver::forget` releases that slot independently of
the event's lifetime. Abandon, Forget and Unbind use the shared request-byte budget but no
ordinary response slot. Failed writes preserve their cause in the receipt.

Regression evidence on macOS arm64: the full-capacity and explicit-Abandon/Forget
wire-count cases fail on the preceding pin and pass here. `runtime_driver` also
checks no-send receipts after decoded completion, outstanding capacity retained
until confirmation, control-byte exhaustion, cleanup-write failure, late replies and
sibling progress. Three older fixture callers now explicitly confirm their
validated terminal result before expecting capacity or an idle transport, as the
raw API already requires. Library, codec and driver tests pass with
`--no-default-features`; the caller's adapter suite covers the 1024-slot contract.
`forgetting_a_decoded_search_releases_its_slot_while_the_event_is_retained`
fails with capacity exhaustion on the preceding pin and passes here, without a
second Abandon or a fabricated semantic confirmation.

After removing the aggregate observation, `cargo +1.97.0 test
--no-default-features --lib raw::tests` (1 test) and `cargo +1.97.0 test
--no-default-features --test runtime_driver` (16 tests) pass on macOS arm64.

## Rust 1.97 strict Clippy (Boundless #316)

The pinned `97a3f20adf4670e2d4ee7ff8ca5da9913aaa1d14` and the issue's
`cd34abf57bab8d1025f26cd6c25429dde95c356f` baseline both reproduce 20 errors
with Rust 1.97.0. Upstream HEAD is still the base release, `1107b192`; its
error conversion, unescaper and transaction iterator retain the same forms,
so there is no newer upstream lint repair to adopt.

- Fourteen `result_large_err` findings come from the 152-byte `OpSend`
  payload. Box only the fork's internal `LdapOp::Raw` payload at its sole
  construction point, `RawHandle::dispatch`. The public `LdapError` variants,
  `From<SendError<...>>`, failed request payload and error source stay intact.
  Raw Unbind still shuts down the writer and terminates after the write.
- Name the raw event's existing completion tuple with a private alias for
  `type_complexity`; its ownership and confirmation behavior stay the same.
- Use `io::Error::other` at the two `io_other_error` sites. Preserve the kind,
  display text and existing I/O cause rather than wrapping the original
  `LdapError` as a new cause. No mutex or poison handling changes.
- Replace the checked `Option` unwrap with `if let`, preserving borrowed
  unescaped strings and the `DecodingUTF8` result for invalid escapes.
- Iterate transaction tags with `for ... in tags.by_ref()`, keeping the
  post-loop rejection of trailing elements after the controls.
- Indent the TLS feature's documentation continuation under its list item.

No lint suppression is added. Preservation tests cover the closed-driver
send error and its retained request/source, queued-operation receipt and
permit release, I/O error kind/cause/display, message-ID exhaustion's kind
and text, unescape failures, and transaction responses with trailing elements.
Existing runtime driver tests exercise physical Unbind and cancellation.

All Cargo checks use the build-slot wrapper with `CARGO_INCREMENTAL=0`.
The fork's ignored lockfile is copied unchanged from the pinned clone for
both baseline worktrees. Verification on macOS arm64, Rust 1.97.0:

| Command | Before | After |
| --- | --- | --- |
| `cargo clippy --no-default-features --lib --tests --locked -- -D warnings` | Exit 101, 20 errors on both pins | Exit 0 |

`cargo test --workspace --no-default-features --lib --tests --locked` also
exits 0, including the preservation tests and the complete runtime codec/driver
and lber library suites. Formatting checks exit 0.

## Typed request validation (Boundless #374)

`protocol::request_allocation` is the shared admission check for
`LdapCodec::validate_request` and `RawHandle::dispatch`, before identifier or
permit acquisition. Its private `footprint` walk detects depth, unsupported tag,
node and retained-allocation limits; `request_allocation` detects frame and total
allocation limits. `RawResponse::allocation_bytes` shares the footprint count but
maps its refusals to the original allocation error and cause, so response
accounting preserves its error contract. Request admission returns `RequestLimit`
as the source of an ordinary `InvalidInput` I/O error, following `OutstandingLimit` and Tokio's codec error
source pattern. Checked arithmetic reports the corresponding limit with no
complete measurement on overflow. The check order and traversal stop points
are unchanged; validation never retries with relaxed limits or traverses again
to obtain a complete count.

Runtime maps this source once instead of reconstructing the codec's decision.
Stopped node/depth traversal has no complete `observed` count. When frame and
total allocation both exceed their limits, frame is reported because it is
checked first. These follow the owner's 2026-10-27 decision: both refusals ask
the caller to shrink the request, without changing the failure contract.

`runtime_codec` regressions `request_depth_refusal_stops_before_counting_the_tree`,
`request_tag_refusal_names_the_encoder_tag_bound`,
`request_node_refusal_has_no_complete_observed_count`,
`request_retained_allocation_refusal_measures_capacity_before_frame`,
`request_frame_refusal_precedes_total_allocation_and_keeps_its_measurement` and
`request_total_allocation_refusal_includes_encoder_and_bookkeeping` cover each
kind, its measurements, precedence and accepted frame/allocation thresholds.

Initial validation on macOS arm64, Rust 1.97.0, with `CARGO_INCREMENTAL=0` and
the machine's build-slot wrapper: `cargo test --no-default-features --test
runtime_codec --test runtime_driver --locked` exits 0 (10 codec and 16 driver
tests); `cargo clippy --no-default-features --lib --tests --locked -- -D
warnings` exits 0. The caller's LDAP module tests retain the pre-dispatch refusal
and unaffected outstanding-search coverage.

Review follow-up: `protocol::tests::response_footprint_refusals_keep_the_allocation_error_and_cause`
checks the response's ordinary `InvalidInput` allocation error and its cause for
excessive depth. Request regressions continue to assert the
typed codec refusals; only the response accounting boundary restores its previous
error after the shared count stops.

Review validation on macOS arm64, Rust 1.97.0, through the build-slot wrapper:
`cargo test --no-default-features --lib --locked -- protocol::tests::` (1 test),
`cargo test --no-default-features --test runtime_codec --locked` (10 tests),
`cargo clippy --no-default-features --lib --tests --locked -- -D warnings` and
`cargo fmt --all --check` all exit 0.


## Restore upstream handle-drop, Unbind and AD Notice behavior (F2/F4/F12a)

Upstream 1107b192 `src/conn.rs:759-802` lets closed handle channels end its
unbiased loop and logs Unbind shutdown errors after the packet was flushed.
The bounded split-I/O loop retains its necessary write/delivery priority, but
now ends when the scrub channel closes instead of starving its other closed
channels. Unbind publishes its ordinary raw/high-level write completion after
flush, then performs upstream's best-effort shutdown with a logged error.
No new teardown error changes an already written receipt.

Upstream `src/protocol.rs:81-90` tolerates AD's misplaced responseName sibling
by ignoring it. The bounded decoder ports that workaround only for message ID
zero's known Notice-of-Disconnection OID, moving the existing parsed tag into
the ExtendedResponse so the caller can recognize the peer end. This minimal
difference preserves exact raw bytes and the fork's required strict controls
and allocation limits; the controls field still uses try_parse_controls.
Message-ID allocation/reuse is unchanged; the retained difference is documented below.

Regressions: `dropping_the_last_handle_ends_the_driver_and_transport`,
`an_unbind_flushed_before_shutdown_failure_is_written`, and
`ad_notice_response_name_is_normalized_without_changing_received_bytes`.
The existing malformed-controls tests continue to exercise strict decoding.

Validation on macOS arm64, Rust 1.97.0: workspace default tests and
`--lib --tests --no-default-features` pass; strict Clippy for library/test
workspace targets passes with default and no-default features; fmt passes.
The wider no-default example build cannot import the feature-gated LdapConn,
and strict all-targets Clippy also reports unchanged needless-question-mark
examples. Those existing example configurations were not repaired or suppressed.

## Monotonic message IDs (F12b)

Unlike upstream `1107b192`'s wrap-and-scan `next_msgid`, the fork never
reissues an ID on a connection. The raw driver's late-reply classification
(`src/raw.rs:412-413`) relies on this, and Boundless uses the wire ID as the
request's immutable identity and Abandon target. Safe reuse would require
control-lifetime binding and a Boundless request-identity cutover. Mature
clients such as ldapts and OpenLDAP libldap do not exclude in-use or
still-answerable IDs when reusing them, so their counters cannot replace
this rule.

Instead of upstream's exhaustion assertion, the fork returns the typed
`LDAP message ID space exhausted` error (`io::ErrorKind::Other`). After
issuing 2,147,483,647 IDs, the connection refuses further requests; the
program must reconnect. Existing regression:
`message_ids_never_alias_an_old_dispatch_after_exhaustion`.

## W17b local search retirement

Selective port of 80903414 onto 607a386e, excluding the conditional 4813bab
write-completion sink. RawDispatch keeps its original borrowing oneshot
receiver and the driver keeps its original write/response APIs. Current
boxed raw operations and bounded response/codec corrections remain.

forget_local retires pending/unconfirmed search tracking without request
byte admission or any packet, returning its outstanding slot immediately.
Tracking is shared with RawHandle; a queued writer cannot recreate a locally
forgotten route. Existing decoded events retain their response bytes and
identifier leases until their owners drop. Admitted forget still writes
first; callers invoke local forget after that result or when admission fails.

At upstream 1107b192 conn.rs::turn, Abandon writes before removing search
tracking; the pinned raw API likewise retired on completed/NoSend only.
Local retirement is needed when a caller refuses notification admission,
which otherwise strands the native outstanding slot. It changes no retry,
timeout or cancellation policy and does not retract accepted writes.

Regression ports: raw::tests::local_forget_needs_no_request_bytes_or_driver_progress
and runtime_driver::local_forget_* cover queued, active and retained-terminal
searches, later request progress and no Abandon.

W17b selective-port validation on macOS arm64, consumer Rust 1.97.0:
`cargo test --no-default-features --features sync --test runtime_driver
local_forget` passes all three new real driver cases (exit 0); strict
`cargo clippy --no-default-features --features sync --lib --tests --
-D warnings` also passes (exit 0). No write-receipt sink is included.

## Buffered responses decoded at each driver turn (Boundless #433)

`turn` splits the transport into read and write halves on entry, so a
blocked write cannot pause response parsing, and rejoins them into one
`Framed` when a `SingleOp` turn ends, so `into_stream` and
`into_security_stream` can recover the exact transport. The reader was
rebuilt with `FramedRead::new` and then given the previous turn's leftover
bytes through `read_buffer_mut`. `FramedRead::new` starts with tokio-util's
`is_readable = false`, and replacing the buffer leaves that flag unchanged,
so the reader polled the transport before decoding frames that were already
buffered. A response that arrived in the same read as the reply ending a
`drive_one` exchange, such as a Notice of Disconnection, was therefore
decoded only when more bytes or EOF arrived. A peer that sends its Notice
and keeps the transport open left the connection waiting until the caller's
bound expired.

Upstream v0.12.1 keeps one `Framed<ConnType, LdapCodec>` in `self.stream`
for the connection's life and reads it with `self.stream.next()`
(`conn.rs:826`), so its readable state is never rebuilt. The patch keeps the
split and the exit rejoin. It builds the read half as the `Framed` type
upstream uses, through `Framed::from_parts`, the same constructor the exit
rejoin already uses. `From<BytesMut> for ReadFrame` sets
`is_readable = !buffer.is_empty()`, so buffered frames are decoded before
the transport is polled again. No API changes. The read buffer's capacity
and `observe_buffers` are unchanged. The read half's `Framed` also holds an
unused write buffer of tokio-util's initial capacity (8 KiB) while a turn
runs.

Regression: `runtime_driver::a_response_buffered_behind_a_completed_exchange_is_delivered_by_the_next_turn`
writes a reply and a Notice in one write, completes `drive_one`, then runs
`drive` while the peer stays open. On macOS arm64 with Rust 1.97.0 it fails
without the `conn.rs` change (the Notice is not delivered within its 2 s
bound; exit 101) and passes with it. With the change, `cargo +1.97.0 test
--no-default-features --workspace --lib --tests` and `cargo +1.97.0 test
--workspace` pass (exit 0), as does strict `cargo +1.97.0 clippy
--no-default-features --lib --tests --locked -- -D warnings` (exit 0).

## Response frame limit as a typed source (Boundless batch D, F8)

The decoder already refuses a response whose BER header announces a frame
longer than `CodecLimits::maximum_frame`, before reading or allocating its
body. It returned the same `InvalidData` "invalid LDAP envelope" error as a
malformed envelope, so Runtime answered a response past its read limit as a
malformed reply (`protocol_response_invalid`), and the program was told the
server sent bad BER instead of that the reply passed a limit it can raise.

Only that comparison changes: it returns `ResponseFrameLimit { maximum }` as
the source of an `InvalidData` I/O error, following `RequestLimit` and
`OutstandingLimit`. Every other decoder refusal, including the GSSAPI wrapped
length check, keeps the generic envelope error. The kind is unchanged, so a
caller that reads only the kind sees what it saw before.

Upstream v0.12.1 has no response frame limit: `decode_inner` asks
`lber::Parser` for a complete tag and returns `Ok(None)` while it is
incomplete, so the buffer grows until the announced frame arrives; any
decoding failure is one `io::ErrorKind::Other` "decoding error". The limit
is the fork's (see "The existing lber parser checks frame ... limits"
above); this patch only names it.

Regression: `runtime_codec::a_response_past_the_frame_limit_is_that_limit_before_its_body_arrives`
decodes a 4-byte header announcing 260 bytes against an 8-byte limit and
asserts the typed source with its maximum, that nothing was consumed, and
that a malformed frame within the limit carries no such source. On macOS
arm64 with Rust 1.97.0 it fails without the `protocol.rs` change (exit 101)
and passes with it. With the change, `cargo +1.97.0 test --no-default-features
--workspace --lib --tests --locked` and `cargo +1.97.0 test --workspace
--locked` pass (exit 0), as do strict `cargo +1.97.0 clippy
--no-default-features --lib --tests --locked -- -D warnings` and `cargo fmt
--all --check`. Runtime maps the source to `limit_exceeded {message_bytes}`
in `ldap::library_failure`; its test is
`protocols::ldap::tests::a_result_past_the_message_limit_is_that_limit`.

## Typed receive EOF for unfinished input

Upstream inherits the default decoder EOF error for residual BER and returns a clean turn end for a boundary socket EOF. The patch provides UnexpectedEof for residual BER and for a boundary read while the existing raw request tracker still owes a result. A completed or abandoned request does not count. EndOfStream identifies only the raw boundary with no result due, preserving the old non-raw turn behavior. Boundless retains Unbind/Notice decisions. Queue shutdown and explicit unbind exits keep their current results.

The rule is that a reliable stream ending before required input completes reports a receive cut. The check point is LdapCodec::decode_eof and LdapConnAsync::turn response reader. Boundless converts its typed native evidence through network::failure and keeps existing answer and end selection. The regressions are protocols::ldap::tests::a_result_cut_mid_message_ends_the_connection and protocols::ldap::tests::drain::completed_entries_precede_the_receive_cut (a 17th entry cannot postpone the failed end behind a full 16-entry public Reply). These tests are run with the Boundless integration change for #836.

Upstream submission is deferred under the owner's no-GitHub-writes instruction for this batch.

### Public API and upstream comparison

The public drive result previously returned Ok for both actual boundary EOF and
normal local completion. The public raw response channel exposes decoded events,
but not the private pending tracker after events have been decoded and queued.
Boundless's routes may still await an event already queued by native, so their
presence is not proof that native owes a result. Draining through a full public
Reply before deciding EOF waits for the consumer; dropping queued completed
results to avoid that wait would lose normal completion. The existing native
tracker already knows complete/abandoned status at the actual read, without a new
pending-operation registry. Residual BER EOF also needs a typed decoder fact;
generic Other cannot be globally relabelled.

Injecting an error on every zero read would fail an already completed native result still queued for Boundless, instead of letting its normal end reach the caller. Only the existing native tracker can distinguish that case at this boundary.

Current upstream's reader ends its drive loop on EOF and its codec inherits the
default decoder EOF error. The patch returns UnexpectedEof for unfinished BER and
for actual raw boundary EOF only when that existing tracker still owes input.
EndOfStream otherwise identifies the raw EOF boundary, so Boundless can drain
already decoded results. Non-raw drive, queue shutdown, completed/abandoned work,
Unbind and checked Notice retain their existing owners; no replay is added.

Regression evidence: at c401ed6225da0998745f3e6ea0d58d1b17404a39 on macOS arm64,
Boundless protocols::ldap::tests::{a_result_cut_mid_message_ends_the_connection,
eof_before_the_dispatched_result_retains_the_receive_cut} and
protocols::ldap::tests::drain::completed_entries_precede_the_receive_cut passed.
The latter sends 16 or 17 search entries without SearchResultDone, observes the
failed connection before consumption, then drains the 16 accepted entries.

## Notice handoff before physical EOF

A pending request previously made result_due_at_eof report UnexpectedEof even
when the same reader had already queued a Notice of Disconnection. The native
driver could reach FIN before the raw consumer parsed that Notice, so Boundless
recorded a failed Connection end and discarded the final Notice event.

RawResponse::is_disconnection_notice owns identification of the normalized
message-ID-zero ExtendedResponse and its final responseName. The decoder's AD
responseName normalization uses the same OID constant. This predicate identifies
a handoff candidate, not a semantically checked normal end. The existing bounded
delivery carries that fact with its one response. Once queued, turn returns
EndingResponse without reading a later FIN or trailing frame. Boundless drains
through its existing semantic parser and Terminal: valid Notice is normal Peer;
invalid LDAPResult fields remain malformed. No pending map is cleared to invent
request completion, and ordinary unsolicited responses do not stop input.

The preceding upstream read loop ends on stream None. It does not expose the
raw pending/completion and Notice handoff this integration needs. OpenJDK's
LdapClient::processUnsolicited parses an ExtendedResponse and force-closes on the
disconnection OID before continuing socket input. This patch uses that message
boundary while retaining this fork's bounded raw delivery and the consumer's
semantic and end owner, rather than moving public delivery into native.

Regression coverage: Boundless
protocols::ldap::tests::pending_request_notice_and_fin_keeps_the_normal_peer_end
uses a dispatched pending delete, Notice and FIN (also with an unfinished BER
suffix) and asserts normal Peer completion, checked cause, final delivery and
repeated recorded-end reports.
protocols::ldap::tests::a_notice_candidate_still_requires_a_valid_ldap_result
covers malformed ending candidates during StartTLS and established operation.
The unchanged unfinished-search/full-queue controls remain required. The native
runtime_driver buffered-response/Notice test now checks EndingResponse without
waiting for the peer to close. Results are recorded by consuming revision,
platform and result after the focused and complete pool runs.

No upstream write or fork push is made in this batch.

Native regression result: revision 6a16e2def292d17ac8b637f0faf2845ba704d938,
macOS arm64, pinned nextest runtime_driver selection with no default features:
22 passed, exit 0. This covers the native handoff; the Boundless integration
regressions and shared-owner checks are verified by the consuming fixup.

The upstream decoder reports syntax through the nominal parser result and preserves the byte header bound separately. The fork's bounded decoder also checks depth, nodes and allocation. The typed limit reports whichever check actually refused the response. Qualification on Windows with Rust 1.97.0 at `bb4f59f` passed all 50 ldap3 and lber library tests with default features disabled (pool `rt-a490fbf1874b419c8f71c33e527e6211`).

## Raw write recipients

Boundless `src/protocols/ldap/session.rs` and `retirement.rs` need the write
result while the receipt reader is parked. The raw driver can deliver it
directly on submit or forget. Upstream has no bounded raw path. This keeps
the fork's write, suppression, rejection and BrokenPipe results, tracking,
response delivery and cancellation behavior. Queue refusal disarms the
unsent recipient before releasing the operation. No retry or timeout changes.

The `recipient` tests in `src/raw.rs` and `tests/runtime_driver.rs` cover
refusal versus accepted writer loss, capacity return, flush, suppression,
rejection and dispatch status with no receipt polling.

The Runtime LDAP pause tests in `tests/runtime_driver.rs` hold the queue
slot or byte permit and check that Abandon of the second completed delete
is suppressed before testing write progress, permit release or cancellation.
This replaces elapsed-time guesses in the fork's tests for Boundless #1916.
Upstream v0.12.1 has no bounded driver. Runtime behavior is unchanged.

## LDAP response extensions (Boundless #2372)

RFC 4511 §4 requires ignoring unknown trailing SEQUENCE components. In
0.12.1 the envelope is read backwards, so an extension can displace the
operation. Our bounded decoder already reads forwards but rejected the
extension as malformed controls or excess fields. In src/protocol.rs and
src/controls_impl.rs consume the optional known fields in order and ignore
only unknown trailing tags. Keep rejecting malformed, repeated or misplaced
controls, criticality and value. The AD Notice adjustment stays first.
Reject another message ID or any known protocolOp tag anywhere in the
tail, including after controls or an extension. Otherwise setup could
accept a successful Bind or StartTLS response and discard a conflicting
refusal. repeated_envelope_fields_never_displace_or_shadow_a_result checks
the error and unchanged input. Unknown application tags remain extensible.

Separately, upstream lber 0.5.1 reads only the low five tag bits and mistakes
a following tag digit for the length. Our bounded parser explicitly refused
high tags. Decode the X.690 §8.1.2.4 identifier before reading the length,
retaining the u64 representation and the existing tree budgets. Invalid
identifiers and framing still fail before the frame is consumed.

Boundless ldap::response needs the known result and controls even when the
message, Control or operation has extensions. The runtime_codec extension
tests use complete DeleteResponses. The lber test_high_tag_number cases
cover nested tags, round trips, overflow, truncation and nonminimal forms.
The shared footprint walk applies its single-octet identifier limit and
wire sizing only to requests. For received operations the raw frame already
supplies the wire size. Count the retained tree including extension fields,
as checked by high_tag_in_a_delete_response_is_charged_after_decode.
Reassess both changes with the next ldap3 or lber release.
