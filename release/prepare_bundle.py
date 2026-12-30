#
# Copyright 2026 Revetware LLC.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

"""Build, sign and verify a local Maven Central ZIP for the selected Revetsec projects."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile


ROOT = Path(__file__).resolve().parents[1]
CORE = ("revetsec", "revetsec-store-conformance", "revetsec-testkit")
ADAPTERS = ("revetsec-servlet-jakarta", "revetsec-servlet-javax", "revetsec-soklet")
MODULES = ("core", *ADAPTERS)
BUNDLE = Path("target/central-publishing/central-bundle.zip")
ARTIFACTS = (".pom", ".jar", "-sources.jar", "-javadoc.jar", "-cyclonedx.json")
HASHES = ("md5", "sha1", "sha256", "sha512")
SIDECARS = ("", ".asc") + tuple("." + alg for alg in HASHES)
NS = {"m": "http://maven.apache.org/POM/4.0.0"}


def release_version(value):
    if not re.fullmatch(r"[0-9]+(?:[.\-][A-Za-z0-9]+)*", value) or re.search(
            r"snapshot|-\d{8}\.\d{6}-\d+$", value, re.I):
        raise ValueError(f"Expected a concrete release version, got {value!r}")
    return value


def projects(root, modules):
    if not modules or len(set(modules)) != len(modules) or not set(modules) <= set(MODULES):
        raise ValueError("Select each module at most once")
    selected = {}
    if "core" in modules:
        selected.update(zip(CORE, (root, root / "store-conformance", root / "testkit")))
    for name in ADAPTERS:
        if name in modules:
            selected[name] = root.parent / name
    return selected


def validate_pom(pom, name, version):
    project = ET.fromstring(pom)

    def value(path):
        return project.findtext(path, "", NS).strip()

    if (value("m:groupId"), value("m:artifactId"), value("m:version"),
            value("m:packaging") or "jar", value("m:scm/m:tag")) != (
            "com.revetsec", name, version, "jar", f"v{version}"):
        raise ValueError(f"Expected com.revetsec:{name}:{version} and SCM tag v{version}")

    # Do not run deploy against an older checkout that would upload on its own.
    plugin = ("m:profiles/m:profile[m:id='release']/m:build/m:plugins/"
              "m:plugin[m:artifactId='central-publishing-maven-plugin']/")
    plugin_version = value(plugin + "m:version")
    if plugin_version == "${central.publishing.plugin.version}":
        plugin_version = value("m:properties/m:central.publishing.plugin.version")
    if (not re.fullmatch(r"\d+\.\d+\.\d+", plugin_version)
            or tuple(map(int, plugin_version.split("."))) < (0, 12, 0)
            or value(plugin + "m:groupId") != "org.sonatype.central"
            or value(plugin + "m:extensions") != "true"
            or value(plugin + "m:configuration/m:skipUpload") != "${central.skipUpload}"
            or value(plugin + "m:configuration/m:autoPublish") != "false"
            or value("m:properties/m:central.skipUpload") != "true"):
        raise ValueError(f"{name} needs the local-only Central plugin configuration")

    if name == "revetsec":
        return version
    dependency = "m:dependencies/m:dependency[m:artifactId='revetsec']/"
    expected = "${project.version}" if name in CORE else "${revetsec.version}"
    if value(dependency + "m:groupId") != "com.revetsec" or value(dependency + "m:version") != expected:
        raise ValueError(f"{name} has an unexpected core dependency")
    return version if name in CORE else release_version(value("m:properties/m:revetsec.version"))


def verify_signature(data, signature, fingerprint, path):
    if not signature.startswith(b"-----BEGIN PGP SIGNATURE-----"):
        raise ValueError(f"Missing armored signature for {path}")
    with tempfile.TemporaryDirectory() as work:
        detached = Path(work, "signature.asc")
        detached.write_bytes(signature)
        result = subprocess.run(
            ["gpg", "--no-options", "--batch", "--no-auto-key-retrieve", "--status-fd=1",
             "--verify", str(detached), "-"], input=data, capture_output=True, timeout=60)
    signers = re.findall(rb"^\[GNUPG:\] VALIDSIG ([A-F0-9]+) ", result.stdout, re.M)
    if result.returncode or signers != [fingerprint.encode("ascii")]:
        raise ValueError(f"Invalid signature or wrong signing key for {path}")


def read_component(bundle, name, version, pom, fingerprint):
    prefix = f"com/revetsec/{name}/{version}/{name}-{version}"
    expected = {prefix + ext + sidecar for ext in ARTIFACTS for sidecar in SIDECARS}
    with zipfile.ZipFile(bundle) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or set(names) != expected:
            raise ValueError(f"{name} bundle has missing, unexpected or duplicate entries. "
                             f"Missing {sorted(expected - set(names))}, extra {sorted(set(names) - expected)}")
        files = {path: archive.read(path) for path in names}

    if files[prefix + ".pom"] != pom:
        raise ValueError(f"{name} bundled POM differs from the selected checkout")
    for extension in ARTIFACTS:
        path = prefix + extension
        data = files[path]
        if not data:
            raise ValueError(f"Empty artifact {path}")
        for alg in HASHES:
            calculated = hashlib.new(alg, data, usedforsecurity=False).hexdigest().encode("ascii")
            if files[f"{path}.{alg}"].strip() != calculated:
                raise ValueError(f"Bad {alg} checksum for {path}")
        verify_signature(data, files[path + ".asc"], fingerprint, path)

    with zipfile.ZipFile(io.BytesIO(files[prefix + ".jar"])) as jar:
        if jar.read(f"META-INF/maven/com.revetsec/{name}/pom.xml") != pom:
            raise ValueError(f"{name} embedded POM differs from the selected checkout")
    with zipfile.ZipFile(io.BytesIO(files[prefix + "-javadoc.jar"])) as docs:
        if not docs.read("index.html") or not docs.read("element-list").strip():
            raise ValueError(f"{name} Javadoc index is empty")
        if any(path.endswith((".woff", ".woff2")) for path in docs.namelist()):
            raise ValueError(f"{name} Javadoc still includes web fonts")
    component = json.loads(files[prefix + "-cyclonedx.json"])["metadata"]["component"]
    if (component["group"], component["name"], component["version"]) != ("com.revetsec", name, version):
        raise ValueError(f"{name} SBOM has inconsistent coordinates")
    return files


def write_bundle(output, files):
    # Verify the exact bytes before making the new file visible. Never replace an earlier release.
    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        candidate = Path(work, "bundle.zip")
        with zipfile.ZipFile(candidate, "x") as archive:
            for path, data in sorted(files.items()):
                archive.writestr(zipfile.ZipInfo(path, (1980, 1, 1, 0, 0, 0)), data,
                                 compress_type=zipfile.ZIP_DEFLATED)
        with zipfile.ZipFile(candidate) as archive:
            if archive.namelist() != sorted(files) or any(archive.read(p) != d for p, d in files.items()):
                raise ValueError("Final ZIP differs from the verified components")
        os.link(candidate, output)
    print(f"{output} ({len(files)} files, {sum(map(len, files.values())):,} uncompressed bytes, "
          f"{output.stat().st_size:,} ZIP bytes)")
    print(f"SHA-256  {hashlib.sha256(output.read_bytes()).hexdigest()}")


def jdk(variable, required):
    path = Path(os.environ.get(variable, "")).resolve()
    if (not (path / "release").is_file()
            or not re.search(rf'^JAVA_VERSION="{required}(?:\.|")', (path / "release").read_text(), re.M)
            or not os.access(path / "bin/javadoc", os.X_OK)):
        raise ValueError(f"Set {variable} to a JDK {required} installation")
    return str(path)


def javadoc_index(version, work, maven, env):
    # The deploy lifecycle installed the core JARs locally. An independent adapter
    # release can instead require an earlier version published on Central.
    index = work / "links" / version / "element-list"
    if not index.exists():
        artifact = work / f"repository/com/revetsec/revetsec/{version}/revetsec-{version}-javadoc.jar"
        if not artifact.is_file():
            subprocess.run([*maven, "org.apache.maven.plugins:maven-dependency-plugin:3.11.0:copy",
                            f"-Dartifact=com.revetsec:revetsec:{version}:jar:javadoc",
                            f"-DoutputDirectory={work}"], cwd=work, env=env, check=True)
            artifact = work / artifact.name
        with zipfile.ZipFile(artifact) as jar:
            data = jar.read("element-list")
        if not data.strip():
            raise ValueError(f"Empty core Javadoc index for {version}")
        index.parent.mkdir(parents=True)
        index.write_bytes(data)
    return index.parent


def prepare(root, version, modules, fingerprint, output):
    release_version(version)
    if not re.fullmatch(r"(?:[A-F0-9]{40}|[A-F0-9]{64})", fingerprint):
        raise ValueError("Supply the full fingerprint of the exact signing key or subkey")
    selected = projects(root, modules)
    if output.suffix != ".zip" or not output.parent.is_dir() or os.path.lexists(output):
        raise ValueError("Choose a new .zip path in an existing directory")
    if any(directory / "target" in output.resolve().parents for directory in selected.values()):
        raise ValueError("Choose an output outside the Maven clean directories")
    poms = {name: (directory / "pom.xml").read_bytes() for name, directory in selected.items()}
    dependencies = {name: validate_pom(pom, name, version) for name, pom in poms.items()}
    homes = {name: jdk("REVETSEC_JDK21_HOME", 21) if name == "revetsec-soklet"
             else jdk("REVETSEC_JDK17_HOME", 17) for name in selected}
    env = os.environ.copy()
    env["REVETSEC_JAVADOC_HOME"] = jdk("REVETSEC_JAVADOC_HOME", 26)
    env.pop("MAVEN_ARGS", None)
    files = {}
    with tempfile.TemporaryDirectory(prefix="revetsec-central-") as directory:
        work = Path(directory)
        settings = work / "settings.xml"
        settings.write_text("<settings/>")
        maven = ["mvn", "-B", "-ntp", "-s", str(settings), f"-Dmaven.repo.local={work / 'repository'}"]
        for name, project in selected.items():
            env["JAVA_HOME"] = homes[name]
            env["PATH"] = homes[name] + os.pathsep + os.environ["PATH"]
            command = [*maven, "-Prelease", "-Dcentral.skipUpload=true", f"-Dgpg.keyname={fingerprint}!"]
            if name in ADAPTERS:
                links = javadoc_index(dependencies[name], work, maven, env)
                command.append(f"-Drevetsec.core.javadoc.location={links}")
            print(f"Preparing com.revetsec:{name}:{version}", flush=True)
            subprocess.run([*command, "clean", "deploy"], cwd=project, env=env, check=True)
            component = read_component(project / BUNDLE, name, version, poms[name], fingerprint)
            files.update(component)
            print(f"Verified {name} ({len(component)} files, {sum(map(len, component.values())):,} bytes)")
    write_bundle(output, files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="expected version of all selected projects")
    parser.add_argument("--modules", choices=MODULES, nargs="+", default=MODULES,
                        help="default all six projects, core always includes both kits")
    parser.add_argument("--signing-fingerprint", type=str.upper, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new ZIP outside target directories")
    args = parser.parse_args()
    try:
        prepare(ROOT, args.version, args.modules, args.signing_fingerprint, args.output)
    except (OSError, ValueError, KeyError, ET.ParseError, subprocess.SubprocessError,
            zipfile.BadZipFile) as error:
        sys.exit(f"Bundle preparation failed: {error}")


if __name__ == "__main__":
    main()
