# Runtime Compatibility Tests Versus Frozen Fixtures

The tests in test/legacy-compatibility.test.ts use real cryptographic operations to construct V1 records during the test run and decrypt them through the production reader. The V2 group test uses the explicit compatibility writer. Existing test/streaming.test.ts tests exercise V3 single- and group-recipient streaming paths.

These tests are valuable compatibility regression tests, but they are not frozen binary fixtures. Their source and crypto provider evolve with the current checkout. The provenance-backed fixture corpus remains a separate requirement documented in [fixtures/mjkb/README.md](./fixtures/mjkb/README.md).
