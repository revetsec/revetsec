# Pinned Soklet adapter test guard

The examples keep the 1.0.0 adapter at commit `12d6637930a00140f41c1a476dfbfaa3772563a3` as a compatibility check. The examples and SCIM workflows run that adapter's tests with the current core checkout and the Soklet version in [pins.json](../../pins.json). They pass both versions to Maven without editing the pinned sources.

`manifest.json` now records the current revision and its complete **197-test** suite. `verification/examples/adapter_compatibility.py` compares the private copy's entire POM, production tree and test tree against that immutable Git revision. It writes no source files. The build must run all 197 tests with zero failures, errors or skips, and the postcondition verifies that neither production nor test inputs changed during the build. `ADAPTER-COMPATIBILITY.json` retains the exact selected source hashes and result counts.

Both examples CI and SCIM interop use the same adapter pin as `examples/pins.json`. Local packaged-example verification records the selected core checkout’s HEAD. CI supplies the exact run revision. No library input, test fixture or dependency is rewritten to accommodate another API generation. Historical qualification records retain the older overlay sources and their original scope.
