# Releasing Revetsec

Releases are project-owner operations. Contributors and automation must not publish, tag, or use signing credentials. The `release` Maven profile creates a complete signed Central bundle locally, but `central.skipUpload` defaults to `true`; Maven cannot upload the bundle unless the owner explicitly overrides that safeguard. The intended path is to inspect the local bundle and upload it manually in the Central Portal.

## Release boundary

A green build is necessary but is not release approval. Before starting a version transition, the owner must explicitly accept the final check that joins the exact release source, artifacts, public API and claims; the compatibility review; any applicable external qualification of pinned third-party dependencies; and the final security-claims audit. Preserve the exact accepted commit IDs and hosted run URLs in the release record.

Copy `release/RELEASE_RECORD.template.json` to the owner-controlled release-record location at the start of the release. Keep its disposition `TEMPLATE` while any field is pending. The template checker validates its shape without treating it as approval:

```sh
python3 verification/verify-release-record.py release/RELEASE_RECORD.template.json --template
```

For each of the five owner acceptance steps, copy `release/OWNER_ACCEPTANCE.template.json` to the evidence root and complete it only when the owner accepts that step. Set its exact `gate` name, version, accepting-owner identity, acceptance time, all four final release commit IDs, and at least one supporting evidence path plus SHA-256. The five allowed `gate` values are:

- `finalQ5`: the final source, artifact, API and claims check across all four repositories;
- `compatibility`: the compatibility review;
- `externalQualification`: qualification of the selected Soklet release. Copy the record’s exact `externalDependencies` array (coordinates and Central repository) into this receipt’s `qualifiedDependencies`. Every other gate uses an empty array;
- `securityClaims`: the final security-claims audit, with the same relative path and SHA-256 recorded in `claimsAudit`;
- `release`: final acceptance once the four prerequisite owner approvals and publication verification are complete. Its recorded acceptance time must be at least as recent as each prerequisite.

Set `disposition` to `ACCEPTED`, hash the completed receipt, and record its relative path and hash in the corresponding `ownerAcceptance` entry. Earlier reviews can be supporting evidence; they do not replace a final receipt bound to the exact four release commits. The final verifier hashes every local supporting file and rejects self-reference, duplicated evidence, a wrong gate/version, a post-release acceptance time, or any commit mismatch.

Use disposition `RELEASED` after all owner approvals and component publication checks are complete. Run `verify-release-record.py` with the root directory containing the recorded evidence. It verifies the archived public key, signer fingerprint, claims audit, owner decisions and receipt hashes. Each signed bundle must reproduce the five payloads and agree with the hosted build, provenance attestations, SBOM and Maven Central publication, including the signed Javadoc JAR. The consumer receipts must cover every selected component, and each GitHub receipt must identify the signed tag, release commit, successful workflows and published release.

Verify the signing key before checking signed bundles. Join the completed hosted run to the bundle, verify its attestations and confirm reproducibility before checking Central. Run the consumers against Central before creating new GitHub Releases. Record final owner acceptance after verifying those releases, then set `releasedAt`.

The v5 release record lists four Git repositories under `releasePlan` and five Maven artifacts under `components`. Core and its three adapters each have a repository version and tag. The store conformance kit shares the core version, source commit, tag and publish decision. Each of the five artifacts has its own signed bundles, attestations, Central receipt and consumer receipt. Set each adapter’s `minimumCoreVersion` to the provided core version in its POM. The top-level `version` must match a repository selected for publication.

A mixed release requires the original bundles, timestamped tag-run attestations and receipts for every retained artifact. The published 1.0.0 artifacts lack contemporaneous tag-run attestations, and that release predates the store kit. Start the five-artifact evidence chain with 1.1.0. Historical 1.0.0 records use the [original verifier](https://github.com/revetsec/revetsec/tree/66532561d27fcb95dfab22f3dadda1fc25f785ac/verification).

For example, after a complete 1.1.0 release, a Jakarta-only 1.1.1 patch selects `revetsec-servlet-jakarta` 1.1.1 with `publish: true` and `minimumCoreVersion: "1.1.0"`. Select core, Soklet and Javax 1.1.0 with `publish: false` and retain the 1.1.0 kit with core. Preserve the signed bundles, Central receipts, provenance and GitHub receipts. For each retained artifact, copy the original release’s `signing` object into its `originalSigning` field and preserve the referenced files relative to the evidence root. If the original record itself retained this component, copy its `originalSigning` object. Verify a fresh key receipt for the new artifacts and use the top-level `signing` object for them and the new record seal. The four source checkouts and all owner acceptance receipts describe this exact combination. When the selected core checkout is a historical tag, pass the new template and the audit for the release being prepared. Archive that audit at the path recorded in `claimsAudit`. The `securityClaims` owner receipt must reference that same file and SHA-256.

```sh
python3 verification/verify-release-sources.py /path/to/source-checkouts \
  --version 1.1.1 --phase release --require-clean --require-tag \
  --record-template /release-records/RELEASE_RECORD.template.json \
  --claims-audit /release-evidence/release/SECURITY_CLAIMS_AUDIT.md
```

For a core-only update, re-run the consumer verification for each retained adapter against the new core. Give `verify-central-consumers.py` the adapter’s own `--version`, the selected runtime `--core-version`, and the adapter’s declared `--minimum-core-version`. The verifier checks the exact Maven and Gradle classpaths and the minimum version declared by the published POM. For the Jakarta-only example use `--component revetsec-servlet-jakarta --version 1.1.1 --core-version 1.1.0`. A changed adapter also runs its own CI against its declared minimum core. Publish a newly selected core before the kit and any adapter that depends on it. For a retained core, preserve the kit’s existing publication and verify its consumer against that same core.

`revetsec-soklet` declares the published provided dependency `com.soklet:soklet:4.0.0` from Maven Central. There is no Soklet source-commit pin in the release source set. If the selected version changes, update the adapter POM and `externalDependencies` in the release-record template together; the four-repository preflight requires them to agree. The release record names Soklet by its coordinates and canonical Central repository and records no Soklet hash.

## Prepare release sources

Use clean, synchronized checkouts and an empty isolated Maven repository. Maven 3 is required; the Central publishing plugin does not support Maven 4. Use the pinned JDKs from CI: the component's compilation JDK plus the separately pinned Corretto 26 Javadoc executable.

For each component selected for publication:

1. Change the project version from its snapshot to its planned release version. When publishing core, update the store kit and packaged consumer POM versions, the kit README install example and the kit SCM tag in the same checkout.
2. In each adapter, set `revetsec.version` to its planned minimum core release. Update the examples, verification tools, README installation snippets and build inputs in the selected code repositories. Do not rewrite preserved evidence from earlier runs.
3. Set the SCM tag to the component’s own `vX.Y.Z` tag. The release configuration test requires the tag for every non-SNAPSHOT POM.
4. Date and finalize `CHANGELOG.md`. Start `release/SECURITY_CLAIMS_AUDIT.md` with `# Revetsec X.Y.Z security claims audit`, using the release version. Record the public claims under `## Approved`, `## Narrowed` and `## Rejected`. Write `None` when a section has no entries. Use the audit’s path and SHA-256 in the security-claims owner receipt.
5. From the core repository, verify the four sibling repositories as one source set. This confirms that no active release input still uses the release's SNAPSHOT coordinate, and checks the release plan, README coordinates, store-test-kit POM version and SCM tag, dated changelogs and release-specific claims audit. It also reports the published Soklet dependency whose exact Central artifacts require owner-recorded external qualification:

   ```sh
   python3 verification/verify-release-sources.py .. \
     --version 1.1.0 \
     --phase release
   ```

   Seeded negative tests intentionally retain SNAPSHOT text and are excluded by the verifier.

6. Run the repository's normal full CI-equivalent matrix and the release configuration tests. The tests run automatically in hosted CI; locally:

   ```sh
   PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s verification -p 'test_release_configuration.py' -v
   ```

   Adapter repositories use `scripts` in place of `verification`.

7. When core is selected for publication, have the owner commit and push it and wait for green hosted CI on that exact head.
8. For every adapter selected for publication, set the workflow’s `REVETSEC_CORE_SHA` to the commit for its minimum core release. Have the owner commit and push the adapter and wait for its exact head to pass hosted CI.
9. Repeat the step 5 check with `--require-clean`. That mode checks clean worktrees and verifies each publishing adapter’s CI pin against its selected minimum core.
10. Create a signed annotated tag at each new release head, then repeat the check with `--require-tag` as well. The local tag check confirms annotation and target identity; the hosted release-evidence workflow remains responsible for requiring GitHub-verified signatures. Build only from those exact tags. Agents do not commit or tag.

Core's unpublished examples pin a Soklet adapter commit in `examples/pins.json`, the examples and SCIM interoperability workflows, and `examples/compatibility/soklet-shared-clock`. That pin may name the adapter commit from before step 8, which keeps the pins acyclic; the release verifier checks only the adapters' core pins. Consumers join the released artifacts through their Maven coordinates, not through source pins.

## Tag provenance evidence

Pushing a release tag starts `.github/workflows/release-evidence.yml`. The workflow accepts only a non-SNAPSHOT POM whose version and SCM tag exactly match the pushed tag, and it asks the GitHub Git Data API to confirm that the tag is annotated and its signature is verified. It has no Central or signing credentials. It builds with `gpg.skip=true` and `central.skipUpload=true`, creates an unsigned payload set, publishes GitHub build-provenance attestations for that set, binds the main JAR to its CycloneDX SBOM in a second attestation, and retains the payloads plus `SHA256SUMS` as workflow evidence.

The core tag workflow runs both the core and store kit builds. Download both artifacts from the same successful run, keeping their directories separate. Each contains its own provenance and SBOM attestation identities. Use the corresponding artifact coordinate and bundle for each command below. Once the approved signed local bundle exists, join the hosted evidence to that bundle with the fail-closed verifier:

```sh
python3 verification/verify-release-evidence.py \
  /downloaded/release-evidence \
  --bundle target/central-publishing/central-bundle.zip \
  --expect com.revetsec:revetsec:1.1.0 \
  --commit FULL_RELEASE_COMMIT_SHA \
  --keyring /temporary/path/revetsec-release-keyring.gpg \
  --expect-fingerprint FULL_RELEASE_SIGNING_FINGERPRINT \
  --output /release-records/revetsec-1.1.0-hosted-evidence.json
```

The hosted evidence contains the five release payloads, `SHA256SUMS`, `ATTESTATIONS.json` and the provenance and SBOM Sigstore bundles. The join verifies the payloads against the signed Central bundle and checks each Sigstore bundle’s SHA-256 against its workflow-recorded ID and URL.

Use GitHub CLI 2.102.0 or newer with read access to workflow runs and artifacts. The verifier requires a successful workflow run and a successful artifact-producing job in the recorded attempt. If only one core matrix job fails, use **Re-run failed jobs** and record the producing attempt for each artifact. The verifier downloads each named artifact from its original attempt and compares its attestation identities and bundle hashes with the join receipt. It verifies each named Sigstore bundle against the release payloads, signer workflow, tag, commit, GitHub Actions OIDC issuer and hosted-runner policy. Both signing certificates must identify that run and attempt. All five payloads require timestamped provenance, and the main JAR’s signed CycloneDX predicate must match the published SBOM. Run this check during the workflow artifact’s 90-day retention period and archive the evidence and resulting receipt.

```sh
python3 verification/verify-release-attestations.py \
  --bundle target/central-publishing/central-bundle.zip \
  --hosted-evidence /release-records/revetsec-1.1.0-hosted-evidence.json \
  --expect com.revetsec:revetsec:1.1.0 \
  --commit FULL_RELEASE_COMMIT_SHA \
  --keyring /temporary/path/revetsec-release-keyring.gpg \
  --expect-fingerprint FULL_RELEASE_SIGNING_FINGERPRINT \
  --gh /path/to/gh \
  --output /release-records/revetsec-1.1.0-attestations.json
```

Record the attestation receipt's relative evidence path and SHA-256. Never use `--skip-signature-verification` for release evidence; it exists only for seeded self-tests.

## Build a local-only Central bundle

Run this only on the clean release host after the signing agent is intentionally primed. Do not place passphrases in the POM, Maven settings, command history, or files. GPG best-practice enforcement is enabled.

```sh
export JAVA_HOME=/path/to/the-component-build-jdk
export REVETSEC_JAVADOC_HOME=/path/to/pinned-corretto-26
mvn -B -ntp -Prelease clean deploy
```

Do not pass `-Dcentral.skipUpload=false` while creating the inspection bundle. A successful release build ends with a message that upload was skipped and leaves:

```text
target/central-publishing/central-bundle.zip
```

The bundle contains the POM, main JAR, source JAR, Javadoc JAR, CycloneDX 1.6 JSON SBOM, one detached signature for each payload, and MD5, SHA-1, SHA-256 and SHA-512 checksums. Core and adapter SBOMs contain only their root component. The kit SBOM includes the matching core, JUnit Jupiter API and its transitive dependency graph. Build the kit after the matching core has been installed in that build’s local Maven repository. From each clean core checkout, run:

```sh
mvn -B -ntp -f store-conformance/pom.xml -Prelease clean deploy
```

This writes `store-conformance/target/central-publishing/central-bundle.zip`. Use `--expect com.revetsec:revetsec-store-conformance:1.1.0` for its bundle comparison, hosted evidence, attestation and Central checks. Archive the two signed kit bundles and all kit receipts under artifact-specific names.

## Verify before upload

Use the public key from the release checkout and the primary fingerprint the owner approved through a separate channel. The verifier inspects the public key offline, checks its fingerprint, validity and signing capability, and creates a receipt.

```sh
python3 verification/verify-release-signing-key.py \
  --public-key release/release-key.asc \
  --expect-fingerprint FULL_RELEASE_SIGNING_FINGERPRINT \
  --output /release-records/revetsec-1.1.0-signing-key.json
```

Copy the exact armored key into the evidence root as `release/keys/<sha256>.asc`, using the SHA-256 from the receipt. Record that relative path and digest in `signing.publicKey` so a retained component can keep its original key after rotation. Record the receipt's relative path and SHA-256 in `signing.receipt`. Use the same key for bundle verification. The inspector checks safe paths, release coordinates, Central metadata, SCM tag, the complete file set and checksums, and all detached signatures. It validates the main, source and Javadoc JARs and the artifact’s reproducible SBOM and dependency graph.

```sh
gpg --batch --dearmor --output /temporary/path/revetsec-release-keyring.gpg release/release-key.asc
python3 verification/verify-central-bundle.py \
  target/central-publishing/central-bundle.zip \
  --expect com.revetsec:revetsec:1.1.0 \
  --keyring /temporary/path/revetsec-release-keyring.gpg \
  --expect-fingerprint FULL_RELEASE_SIGNING_FINGERPRINT
```

The adapter bundles can be inspected with the core repository's copy of the script by changing `--expect` to the adapter coordinates. Never use `--skip-signature-verification` for a real release; that option exists only for the verifier's seeded self-tests.

Build twice in independent clean directories with the same pinned toolchains, then have the verifier inspect both bundles and compare their payloads:

```sh
python3 verification/verify-central-bundle.py \
  /first/target/central-publishing/central-bundle.zip \
  --compare-to /second/target/central-publishing/central-bundle.zip \
  --expect com.revetsec:revetsec:1.1.0 \
  --keyring /temporary/path/revetsec-release-keyring.gpg \
  --expect-fingerprint FULL_RELEASE_SIGNING_FINGERPRINT \
  --output /release-records/revetsec-1.1.0-reproducibility.json
```

The POM, main JAR, source JAR, Javadoc JAR, and SBOM must match byte for byte. The verifier fully validates both bundles before comparing those five SHA-256 values and creates a receipt containing both bundle hashes, the primary signing fingerprint, signature-verification results and matching payload hashes. `gpgv` must report that every detached signature chains to the explicitly pinned primary fingerprint; trusting whichever key happens to be in the supplied keyring is not sufficient. Copy both exact signed bundle ZIPs into distinct relative paths under the evidence root and record those paths and hashes in the component's `bundleEvidence.first` and `bundleEvidence.second` entries. Record the receipt's relative evidence path and SHA-256. Final verification reads and hashes the preserved ZIP bytes; a receipt or hash without the actual bundle is not sufficient. Bundle and detached-signature bytes need not match because their containers/signature creation times can differ.

## Publish and verify

For each component in release order:

1. Upload the already verified ZIP through the Central Portal.
2. Wait for Portal validation, inspect the exact coordinates and file list, and publish manually.
3. Verify that the canonical Maven Central HTTPS repository serves the exact five payloads and five signatures from the approved bundle. This command fully revalidates both the local bundle and the downloaded publication, verifies every signature, rejects redirects and noncanonical hosts, and writes a create-new receipt:

   ```sh
   python3 verification/verify-central-publication.py \
     target/central-publishing/central-bundle.zip \
     --expect com.revetsec:revetsec:1.1.0 \
     --keyring /temporary/path/revetsec-release-keyring.gpg \
     --expect-fingerprint FULL_RELEASE_SIGNING_FINGERPRINT \
     --output /release-records/revetsec-1.1.0-central.json
   ```

4. Resolve, compile and run both consumers from a fresh repository bound to the signed Central receipt. The verifier first validates the publication receipt and configures Maven to use its canonical Central URL (`https://repo.maven.apache.org/maven2` or `https://repo1.maven.org/maven2`). It compares the resolved component JAR and POM with their recorded hashes before compiling. Gradle consumes the same files offline. Both builds must produce the expected classpath and link representative public classes.

   ```sh
   python3 verification/verify-central-consumers.py \
     --component revetsec \
     --version 1.1.0 \
     --central-receipt /release-records/revetsec-1.1.0-central.json \
     --java-home /path/to/release-consumer-jdk \
     --maven /path/to/mvn \
     --gradle-distribution /path/to/gradle-9.8.2-bin.zip \
     --output /release-records/revetsec-1.1.0-consumers.json
   ```

   Repeat for the kit with `--component revetsec-store-conformance`, the core version, and the kit’s Central receipt. Its consumer declares only the kit and checks the classpath containing its matching core and JUnit dependencies. Repeat for each adapter with its component name. The Soklet adapter also requires `--soklet-version` naming the owner-approved literal release selected in its POM; the verifier refuses a different version. Its receipt retains the published adapter POM's exact provided dependencies and the Soklet artifacts it resolved from canonical Central. Copy the Soklet coordinates into the release record's single `externalDependencies` entry. Final verification requires the source template, published adapter POM, Maven and Gradle classpaths, release record, and `externalQualification` owner acceptance to name the same Soklet release. Record the Central deployment, publication and consumer receipts, tag, commit, hosted run, and separately named provenance/SBOM attestation links.

After all selected consumers pass, create one GitHub Release per newly published repository from its existing signed tag. Core and kit share one GitHub Release. Verify the annotated tag and direct commit target, successful CI and release-evidence runs for that commit, and the published non-draft, non-prerelease release.

```sh
python3 verification/verify-github-release.py \
  --repository revetsec \
  --version 1.1.0 \
  --commit FULL_RELEASE_COMMIT_SHA \
  --ci-run https://github.com/revetsec/revetsec/actions/runs/CI_RUN_ID \
  --release-evidence-run https://github.com/revetsec/revetsec/actions/runs/RELEASE_RUN_ID \
  --output /release-records/revetsec-1.1.0-github.json
```

Verify the GitHub Release for each newly published repository. Retain prior GitHub receipts for components already published at the time of source acceptance. Record every receipt’s relative evidence path and SHA-256. `GITHUB_TOKEN` is optional for public repositories; if supplied, use a read-only token and do not place it on the command line. After verifying all five components and their repositories’ GitHub Releases, create the final `release` owner-acceptance receipt bound to those exact release commits and supporting evidence. Set `releasedAt` after that acceptance, then validate the filled release record without `--template`:

```sh
python3 verification/verify-release-record.py \
  /release-records/RELEASE_RECORD.json \
  --evidence-root /release-evidence
```

Do not rewrite the verified record. Detach-sign its exact bytes with the recorded release key, then verify the signature, the complete transitive evidence graph and the signature chronology in one create-new seal receipt:

```sh
gpg --batch --armor --detach-sign \
  --local-user FULL_RELEASE_SIGNING_FINGERPRINT \
  --output /release-records/RELEASE_RECORD.json.asc \
  /release-records/RELEASE_RECORD.json

python3 verification/verify-release-record-seal.py \
  /release-records/RELEASE_RECORD.json \
  --signature /release-records/RELEASE_RECORD.json.asc \
  --evidence-root /release-evidence \
  --keyring /temporary/path/revetsec-release-keyring.gpg \
  --output /release-records/RELEASE_RECORD.seal.json
```

Preserve the exact record, detached signature and seal receipt with the release evidence. The seal verifier requires the signature to chain to the record's pinned primary fingerprint and to have been created at or after `releasedAt`.

Announce the release after verifying its GitHub Releases and final release record. Include only the claims accepted in the release audit.

If Portal validation, signature verification, reproducibility, Central resolution, consumer execution or provenance validation fails, stop. Do not repair a staged deployment in place or publish a different byte set under the same version; discard it, correct the source or release process, and start again with a new owner-approved candidate.
