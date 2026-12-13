## Summary

<!-- Describe the change and why it is needed. -->

## Scope

- [ ] Protocol / wire-format change
- [ ] Cryptographic handler or suite change
- [ ] Legacy compatibility / migration
- [ ] Public SDK API or developer-experience change
- [ ] Tests / fuzzing / CI
- [ ] Documentation
- [ ] Dependencies / build

## Documentation and compatibility

- [ ] Updated the V4 wire specification for any wire-level change.
- [ ] Updated API_REFERENCE.md and public JSDoc for exported API changes.
- [ ] Updated COMPATIBILITY.md for reader, writer, or migration changes.
- [ ] Updated SECURITY_REVIEW.md for security boundaries or review evidence.
- [ ] Preserved or explicitly changed V1/V2/V3 compatibility.
- [ ] Did not describe generated test vectors as historical released artifacts.

## Security

- [ ] Unsupported versions/suites fail closed; no implicit downgrade.
- [ ] No secret material is logged, serialized, or exposed in errors.
- [ ] Nonce, AAD, key derivation, authentication, and zeroization behavior reviewed where relevant.
- [ ] Recipient isolation and malformed-input behavior tested where relevant.
- [ ] Independent review status is represented accurately; internal CI is not called an audit.

## Validation

- [ ] Typecheck passed.
- [ ] Tests passed.
- [ ] Build passed.
- [ ] Rust tests passed where relevant.
- [ ] Cross-language fixtures passed where relevant.
- [ ] Exact CI results and known limitations are summarized below.

## Validation notes

<!-- Exact commands, CI links, known limitations, and follow-up work. -->
