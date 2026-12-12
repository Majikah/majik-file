## Summary

<!-- Describe what this PR changes and why. -->

## Scope

- [ ] Protocol / wire-format change
- [ ] Cryptographic handler or suite change
- [ ] Legacy compatibility / migration
- [ ] Public SDK API change
- [ ] CLI change
- [ ] Documentation / planning
- [ ] Dependencies / build / CI

## Plan and specification maintenance

- [ ] Updated IMPLEMENTATION_CHECKLIST.md for completed and remaining work.
- [ ] Updated MASTERPLAN.md if architecture, algorithm, compatibility, milestone, or release decisions changed.
- [ ] Updated the relevant MJKB specification before or with wire-format changes.
- [ ] Clearly marked planned behavior separately from implemented behavior.
- [ ] Added a PR-history entry to the checklist.

## Compatibility and security

- [ ] Existing V1/V2/V3 behavior is preserved or migration behavior is explicitly documented.
- [ ] No new writes silently downgrade to an older protocol.
- [ ] Unsupported versions and algorithms fail closed.
- [ ] No secret material is logged, serialized, or exposed in errors.
- [ ] Associated data, key derivation context, nonce use, and authentication behavior were reviewed where applicable.
- [ ] Recipient isolation and key identity binding were tested where applicable.

## Dependencies

- [ ] Checked current stable and compatible versions of changed direct dependencies.
- [ ] Updated package.json and package-lock.json together.
- [ ] Reviewed dependency breaking changes and crypto/security implications.
- [ ] Documented any dependency intentionally left below latest.

## Validation

- [ ] Typecheck passed.
- [ ] Unit tests passed.
- [ ] Build passed.
- [ ] Legacy fixture tests passed where relevant.
- [ ] TypeScript/Rust compatibility tests passed where relevant.
- [ ] CLI tests passed where relevant.
- [ ] CI results are linked or summarized below.

## Validation notes

<!-- Include exact commands, relevant CI links, known limitations, and follow-up work. -->
