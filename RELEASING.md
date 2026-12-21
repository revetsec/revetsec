# Releasing Revetsec

The project owner runs `mvn clean deploy -Prelease` to sign and upload an artifact.
Maven waits for Central validation. Publish the validated deployment in the
[Central Portal](https://central.sonatype.com/publishing).

## Prepare the release commits

1. Set the project version and SCM tag in each Maven project you are releasing.
   For a core release, update the store kit, the test kit and their consumers to
   the same version, and give both kits the core SCM tag. Update the example and verification inputs
   that refer to the old core version. When a new release line starts, update
   the supported versions in `SECURITY.md` and copy the file to the adapters.
2. Set each released adapter's `revetsec.version` to the minimum published core
   version it requires. Keep the README coordinates and dated changelogs in
   sync with the release POMs.
3. Commit and push core. Set each adapter's `REVETSEC_CORE_SHA` in
   `.github/workflows/ci.yml` to the pushed commit for its minimum core version.
   Commit and push the adapters. Wait for CI on those release commits.
4. From each repository being released, tag the tested commit and push the tag.
   Core and its two kits share one tag. Use `git tag -s` if you sign Git tags.

```sh
git status --short
git tag -a v1.2.0 -m "Release 1.2.0"
git push origin refs/tags/v1.2.0
```

## Set up Maven and signing

Use Maven 3.9.x. Build core, both kits and the Servlet adapters with Corretto 17.
Build the Soklet adapter with Corretto 21. Point `REVETSEC_JAVADOC_HOME` at the
Corretto 26 JDK used by CI. Make the release OpenPGP key available to your GPG
agent. Maven signs with the selected key. If you have several keys, pass
`-Dgpg.keyname=YOUR_RELEASE_KEY_FINGERPRINT`. The public key is in
[`release/release-key.asc`](release/release-key.asc).

Add a server entry to the `<servers>` section of your Maven `settings.xml`.
Use the username and password from a Central Portal user token. This example
takes them from the environment.

```xml
<server>
  <id>central-portal</id>
  <username>${env.CENTRAL_TOKEN_USERNAME}</username>
  <password>${env.CENTRAL_TOKEN_PASSWORD}</password>
</server>
```

## Deploy and publish

Build from clean checkouts of the tags. Use `git switch --detach v1.2.0` in
each checkout before building that release. In the commands below, `WS` is
the directory containing the four sibling code checkouts.

Start with a fresh local Maven repository so a locally installed build of a
dependency cannot take the place of the published JAR. Run this once in the
release shell and keep the same repository for core, both kits and all adapters.

```sh
RELEASE_REPO=$(mktemp -d)
export MAVEN_ARGS="${MAVEN_ARGS:-} -Dmaven.repo.local=$RELEASE_REPO"
```

First, set `JAVA_HOME` to Corretto 17 and run from the tagged core checkout.

```sh
cd "$WS/revetsec"
mvn clean deploy -Prelease
```

Publish core in the Central Portal before publishing anything that depends on it.
Core's deploy lifecycle installs the artifact in the build's local Maven
repository for the store kit and the test kit. From the same tagged checkout,
run both kit deploys.

```sh
mvn -f store-conformance/pom.xml clean deploy -Prelease
mvn -f testkit/pom.xml clean deploy -Prelease
```

Open each kit's validated deployment in Central and publish it. For the
adapters, wait for their minimum core release to be available on Central.
Extract that core release's Javadoc JAR so Maven can link to the exact core
API. When deploying matching versions from sibling checkouts, use the JAR
built in the core deploy. For an adapter-only release, use its minimum core
version's Javadoc JAR from Central.

```sh
CORE_JAVADOC_DIR=$(mktemp -d)
unzip -q "$WS/revetsec/target/revetsec-1.2.0-javadoc.jar" -d "$CORE_JAVADOC_DIR"
test -s "$CORE_JAVADOC_DIR/element-list"

# Run each command from the corresponding tagged checkout.
# Use Corretto 17 for the Servlet adapters.
cd "$WS/revetsec-servlet-jakarta"
mvn clean deploy -Prelease -Drevetsec.core.javadoc.location="$CORE_JAVADOC_DIR"

cd "$WS/revetsec-servlet-javax"
mvn clean deploy -Prelease -Drevetsec.core.javadoc.location="$CORE_JAVADOC_DIR"

# Switch JAVA_HOME to Corretto 21 for Soklet.
cd "$WS/revetsec-soklet"
mvn clean deploy -Prelease -Drevetsec.core.javadoc.location="$CORE_JAVADOC_DIR"
```

Publish each validated adapter deployment in the Central Portal. Once published,
check that the coordinates resolve from a fresh Maven repository. Create the
GitHub Releases from the existing tags and their changelog entries.

To build a signed ZIP locally for inspection, run the same deploy command with
`-Dcentral.skipUpload=true`. The ZIP is written to
`target/central-publishing/central-bundle.zip` within each project.

## Publish documentation

The four Javadoc sites are separate checkouts. Extract each released Javadoc
JAR and sync the generated site into the corresponding checkout's `dist/`.
Review the diff and push the site's Render deployment branch. Follow each
site's README for its checkout and paths.

The website has its own Render deployment. Its production build uses
`npm ci --ignore-scripts && npm run build:production` and publishes `dist/`.
