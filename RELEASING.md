# Releasing Revetsec

The owner prepares one signed ZIP locally for each coordinated release. Upload
that ZIP once and publish the validated deployment in the Central Portal.

## Prepare the release commits

1. Set the project version and SCM tag in each Maven project you are releasing.
   For a core release, update the store kit, the test kit and their consumers to
   the same version, and give both kits the core SCM tag. Update the example and verification inputs
   that refer to the old core version. When a new release line starts, update
   the supported versions in `SECURITY.md` and copy the file to the adapters.
2. Set each released adapter's `revetsec.version` to the minimum core
   version it requires. Keep the README coordinates and dated changelogs in
   sync with the release POMs.
3. Commit and push core. Set each adapter's `REVETSEC_CORE_SHA` in
   `.github/workflows/ci.yml` to the pushed commit for its minimum core version.
   Commit and push the adapters. Wait for CI on those release commits.
4. From each repository being released, tag the tested commit and push the tag.
   Core and its two kits share one tag. Use `git tag -s` if you sign Git tags.

```sh
git status --short
git tag -a v1.3.0 -m "Release 1.3.0"
git push origin refs/tags/v1.3.0
```

## Prepare one signed bundle

Use clean checkouts of the selected tags. Keep the adapter checkouts next to
`revetsec/`, named `revetsec-servlet-jakarta`, `revetsec-servlet-javax` and
`revetsec-soklet`. Run the commands from the core checkout. You need Python 3.10+,
Maven 3.9.x and GnuPG. Unlock the signing key in your GPG agent and supply the
full fingerprint of the exact signing key or signing subkey. Check it against
the [release public key](release/release-key.asc). No Portal token is needed.

```sh
export REVETSEC_JDK17_HOME=/path/to/corretto-17
export REVETSEC_JDK21_HOME=/path/to/corretto-21
export REVETSEC_JAVADOC_HOME=/path/to/corretto-26
export RELEASE_SIGNER=FULL_SIGNING_KEY_FINGERPRINT
version=1.3.0

python3 release/prepare_bundle.py --version "$version" \
  --signing-fingerprint "$RELEASE_SIGNER" --output "../revetsec-$version.zip"
```

The [preparation script](release/prepare_bundle.py) checks the selected POMs
before any build. It uses fresh Maven user settings and one temporary Maven
repository for the run. Dependency resolution needs access to Maven Central.
Each project runs its tests and signs its local artifacts with
`mvn -Prelease -Dcentral.skipUpload=true clean deploy`. The release profile
also defaults to skipping upload. The core build installs its JARs locally
so both kits and any adapters targeting that version can build immediately.

| Selection | Build JDK | Contents |
| --- | --- | --- |
| Default | 17 and 21 | Core, both kits and all three adapters |
| `--modules core` | 17 | Core, store conformance kit and test kit |
| `--modules revetsec-servlet-jakarta revetsec-servlet-javax` | 17 | Both Servlet adapters |
| `--modules revetsec-soklet` | 21 | Soklet adapter alone |

Select only new coordinates. All selected modules must declare the requested
version and matching SCM tag. An adapter can require an older published core.
The script uses the Javadoc index from its declared minimum core, fetching that
version from Central if needed. JDK 26 generates the release documentation with
`--no-fonts` so it uses system fonts.

Each project's `target/central-publishing/central-bundle.zip` is an intermediate
file. The script verifies the POM, main JAR, sources, Javadoc, CycloneDX SBOM,
detached signatures and all four checksum files per artifact. It preserves their
bytes in one [Maven-layout ZIP](https://central.sonatype.org/publish/publish-portal-upload/)
and reports the file count, uncompressed byte count, ZIP size and SHA-256.
An existing output is never replaced. If a check fails, fix it and rerun the
command. Discard any intermediate bundles from a failed attempt.

## Upload and publish

1. Inspect the final ZIP with `unzip -l "../revetsec-$version.zip"`. A full release
   contains 180 files across six coordinates. Check the monthly totals in the
   [Usage Center](https://central.sonatype.com/publishing/usage). One coordinated
   publication counts as one release. The files and their sizes still count.
2. In the [Central Portal](https://central.sonatype.com/publishing/deployments),
   choose **Publish Component** and upload only the final ZIP. Wait for validation.
   If interrupted, look for that deployment before uploading again.
3. Review all coordinates and versions, then select **Publish** once. Published
   coordinates are immutable. Check that every coordinate resolves from a fresh
   Maven repository and compare the downloaded artifacts with the signed files.
4. Create the GitHub Releases from the existing tags and their changelog entries.

## Publish documentation

The four Javadoc sites are separate checkouts. Extract each released Javadoc
JAR and sync the generated site into the corresponding checkout's `dist/`.
Review the diff and push the site's Render deployment branch. Follow each
site's README for its checkout and paths.

The website has its own Render deployment. Its production build uses
`npm ci --ignore-scripts && npm run build:production` and publishes `dist/`.
