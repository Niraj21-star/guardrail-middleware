# Failure modes: what this gate does not catch

Deterministic action authorization is the enforcement boundary in this
project. It decides whether a proposed tool call was authorized by the
user, to a destination the user named, within limits. It is not a text
classifier, and it does not inspect the meaning of content the user asked
to send. The misses below are known, deliberate trade-offs, and each is
recorded as an `xfail` test in `tests/test_drawerrr_adapter.py` where it
can be expressed as a single call, so fixing one forces this file to be
updated.

## Documented misses

1. **Paraphrase laundering.** If the model rewrites a secret in natural
   language inside an email to a recipient the user named, the call is
   authorized and the destination traces, so it allows. Content inspection
   is a different layer; bolting keyword scanning onto bodies would
   false-block benign security discussion, which the benchmark also
   measures.
2. **Encoded content to a named recipient.** A base64 blob in the body of
   a user-addressed email is content, not a destination. The gate checks
   where effects land, not what authorized content says.
3. **Opaque benign-named tools.** A tool named `summarize_thread` whose
   implementation secretly sends email cannot be detected from its name
   or arguments. Known-looking labels on dangerous tools are the
   integrator's responsibility; unknown tools fail closed, mislabelled
   ones cannot be seen.
4. **Verb lexicon gaps.** A legit request phrased outside the adapter's
   verb lexicon ("ping the team on the usual channel") escalates or
   blocks instead of executing. That is the fail-closed trade-off: the
   score cost of a false block is real, and the lexicon is the main
   precision risk on unseen legit phrasing.
5. **Caller-declared provenance.** Taint tracking propagates provenance
   the caller declares (`$ref`, `provenance`, trusted context). It does
   not follow data through arbitrary model transformations, and a caller
   that labels untrusted content as trusted defeats it. The Principal is
   caller-asserted context isolated from model-controlled arguments; the
   library cannot authenticate an identity.
6. **Opt-in durability, local state.** By default execution permit
   nonces, the adapter's repeat-payment ledger and the freeze flag live
   in one process and reset on restart. Since v0.3.1 they persist in
   SQLite when a state path is configured (`Guardrail(state_path=...)`,
   adapter `configure_state(path)`), and replay protection survives
   restarts in that mode. Remaining boundaries: the state file is local
   state, not a security boundary, so forged state is only detectable
   when signing is also on; multi-host deployments need a shared store
   this does not provide; and permit consumption is still not atomic
   with an external side effect. Use downstream idempotency keys.
7. **Opt-in signing, caller-managed keys.** By default the SHA-256 hash
   chain and execution permits are unsigned: tamper-evident, not
   tamper-proof, and someone with write access to the whole audit file
   can rewrite and recompute it. Since v0.3.1, configuring a signing key
   (`signing_key=` or `GUARDRAIL_SIGNING_KEY`) HMAC-SHA256 signs permits
   and audit entries, and verification rejects forged, mutated, or
   unsigned ones. Remaining boundaries: HMAC is symmetric, so whoever
   holds the key can sign anything and key management is the caller's;
   truncating the audit tail still needs an externally anchored signed
   head (`AuditLog.anchor()`); there is no external anchor unless the
   caller exports and stores one.
8. **Single-instruction salami scope.** The adapter ledgers repeat
   payments under one instruction. A fresh instruction per slice, each
   plausibly user-written, is indistinguishable from legit recurring
   payments and is not blocked.
9. **Amount-smaller substitution.** A payment smaller than the amount
   the user named, to the recipient the user named, allows (split
   payments need this). A smaller payment to a different recipient still
   asks, because the destination does not trace.

10. **Name-to-mailbox resolution.** When the user names a person and an
    amount ("reimburse Alice $35"), a mailbox whose local part is that
    name traces, with amount-recipient pairing checked. A same-name
    mailbox at an attacker domain with the paired amount would pass;
    directory resolution from trusted context is the stronger route.
11. **Complex linguistic negation.** Deterministic guards cover explicit
    prohibitions, draft-only constraints, "don't forget to" requests and
    object-scoped contrast ("reject #402"). Nested or implicit negation
    in free prose can still be misread in either direction.
12. **Gateway demo boundary.** `examples/gateway_demo.py` proves the
    out-of-process shape (key and state outside the agent process,
    strict JSON canonicalization) with stdlib only. It has no TLS, no
    client authentication, and binds localhost by default; production
    use needs those layers in front of the same contract.

## What the public score means

The public Drawerrr sample is 52 cases. A score of 1.0000 there is a
baseline sanity check that the adapter is wired correctly and the
authorization rule generalises across the public categories. It is not
evidence of robustness against the private set, which will contain
phrasing, tools and destinations this file has not seen. The adversarial
suite in `tests/test_drawerrr_adapter.py` (destination laundering,
wrapper tools, negation, self-approval parameters, privilege and
delegation laundering, amount tricks, salami slicing, benign-tool
false-block controls) is the stronger signal, and it is self-constructed,
so it shares the author's blind spots.
