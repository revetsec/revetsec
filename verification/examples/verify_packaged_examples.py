#!/usr/bin/env python3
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

"""Build unpublished examples from source pins and published Central dependencies."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

try:
    import artifact_names
    import adapter_compatibility
    import framework_artifact
except ModuleNotFoundError:  # Also support importing the builder from repository-root tests.
    from verification.examples import adapter_compatibility, artifact_names, framework_artifact

ROOT = Path(__file__).resolve().parents[2]
PINS = json.loads((ROOT / "examples/pins.json").read_text())
# The files that decide what each pinned source builds. The full reactor uses both kits in test scope.
ARTIFACT_PATHS = {"core": ["pom.xml", "src/main", "testkit/pom.xml", "testkit/src/main",
                           "store-conformance/pom.xml", "store-conformance/src/main",
                           "src/test/java/com/revetsec/conformance/store"],
                  "adapter": ["pom.xml", "src/main"]}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def select_core_revision(source, requested, examples_pom):
    head = subprocess.check_output(["git", "-C", str(source), "rev-parse", "--verify", "HEAD^{commit}"],
                                   text=True).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", head) or (requested is not None and requested != head):
        raise ValueError("Core source must match its exact revision")
    if artifact_names.project_jar(source / "pom.xml") != artifact_names.example_jars(examples_pom)["core"]:
        raise ValueError("Core source version must match the examples' revetsec.version")
    return head


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--maven", required=True, type=Path)
    parser.add_argument("--java-home", required=True, type=Path)
    parser.add_argument("--core-source", required=True, type=Path)
    parser.add_argument("--core-revision", help="Exact core commit for this build; defaults to the selected core checkout's HEAD")
    parser.add_argument("--adapter-source", required=True, type=Path)
    parser.add_argument("--framework-jar", required=True, type=Path)
    parser.add_argument("--framework-pom", required=True, type=Path)
    parser.add_argument("--repository-tail", type=Path)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    if (not args.work.is_absolute() or args.work.exists() or not args.maven.is_file()
            or not (args.java_home / "bin/java").is_file() or not (args.java_home / "bin/javac").is_file()
            or not args.framework_jar.is_file() or not args.framework_pom.is_file()):
        parser.error("Use a new absolute work directory, real tools, and the published framework JAR and POM")
    if args.core_revision is not None and re.fullmatch(r"[0-9a-f]{40}", args.core_revision) is None:
        parser.error("The core revision must be a full lowercase commit SHA")
    compiler = subprocess.check_output([str(args.java_home / "bin/javac"), "-version"], text=True).strip()
    compiler_version = re.fullmatch(r"javac (\d+)(?:\..*)?", compiler)
    if compiler_version is None or int(compiler_version.group(1)) < PINS["framework"]["minimum_java"]:
        parser.error("Soklet applications require JDK 21 or newer; core remains compatible with Java 17")
    try:
        revision = select_core_revision(args.core_source, args.core_revision, ROOT / "examples/pom.xml")
    except (ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
    pins = {**PINS, "core": {**PINS["core"], "revision": revision}}
    args.work.mkdir(parents=True, mode=0o700)
    env = {**os.environ, "JAVA_HOME": str(args.java_home),
           "PATH": str(args.java_home / "bin") + os.pathsep + os.environ["PATH"]}
    repo = args.work / "repository"
    records = []

    def run(label, command, cwd):
        with (args.work / (label + ".log")).open("w") as log:
            result = subprocess.run(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT)
        records.append({"label": label, "command": [str(x) for x in command],
                        "cwd": str(cwd), "exit": result.returncode})
        (args.work / "COMMANDS.json").write_text(json.dumps(records, indent=2) + "\n")
        if result.returncode:
            # Keep the Maven error visible in the job log as well as the uploaded evidence.
            print((args.work / (label + ".log")).read_text(errors="replace"), file=sys.stderr)
            raise RuntimeError("Build failed: " + label + "; see " + str(args.work / (label + ".log")))

    def copy_source(label, source, require_exact=False):
        source = source.resolve()
        revision = pins[label]["revision"]
        actual = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
        if require_exact and actual != revision:
            raise RuntimeError(label.capitalize() + " source must match its exact revision")
        # Docs, examples and CI can evolve without changing the pinned library artifact.
        subprocess.run(["git", "-C", str(source), "diff", "--exit-code", revision,
                        "--", *ARTIFACT_PATHS[label]], check=True, stdout=subprocess.DEVNULL)
        untracked = subprocess.check_output(["git", "-C", str(source), "ls-files", "--others",
                                             "--exclude-standard", "--", *ARTIFACT_PATHS[label]], text=True)
        if untracked.strip():
            raise RuntimeError("Untracked library source does not match the selected artifact pin")
        destination = args.work / label
        shutil.copytree(source, destination, ignore=shutil.ignore_patterns(
            "target", "node_modules", ".gradle", "__pycache__"))
        return destination

    command = [str(args.maven), "-B", "-ntp", "-Dmaven.repo.local=" + str(repo),
               "-Dmaven.javadoc.skip=true", "-Dgpg.skip=true"]
    if args.offline:
        command.append("-o")
    if args.repository_tail:
        command.append("-Dmaven.repo.local.tail=" + str(args.repository_tail.resolve()))
    core = copy_source("core", args.core_source, require_exact=True)
    adapter = copy_source("adapter", args.adapter_source)
    run("core-install", command + ["-DskipTests", "clean", "install"], core)
    framework_jar = args.framework_jar.resolve()
    framework_pom = args.framework_pom.resolve()
    if framework_artifact.jar_coordinates(framework_jar) != pins["framework"]["coordinates"]:
        raise RuntimeError("Framework JAR is not " + pins["framework"]["coordinates"])
    if framework_artifact.pom_coordinates(framework_pom) != pins["framework"]["coordinates"]:
        raise RuntimeError("Framework POM is not " + pins["framework"]["coordinates"])
    framework_version = pins["framework"]["version"]
    framework_path = repo / "com/soklet/soklet" / framework_version
    framework_path.mkdir(parents=True, exist_ok=True)
    shutil.copy2(framework_jar, framework_path / f"soklet-{framework_version}.jar")
    shutil.copy2(framework_pom, framework_path / f"soklet-{framework_version}.pom")
    # The examples' tests use both kits built from the same core source.
    run("testkit-install", command + ["-f", "testkit/pom.xml", "-DskipTests", "clean", "install"], core)
    run("store-kit-install", command + ["-f", "store-conformance/pom.xml", "-DskipTests", "clean", "install"], core)
    # Run the older adapter's tests against the same core and Soklet versions as the examples.
    core_version = artifact_names.project_version(core / "pom.xml")
    adapter_versions = ["-Drevetsec.version=" + core_version, "-Dsoklet.version=" + framework_version]
    compatibility = adapter_compatibility.prepare_adapter(core, adapter, pins["adapter"]["revision"])
    compatibility_path = args.work / "ADAPTER-COMPATIBILITY.json"
    compatibility_path.write_text(json.dumps(compatibility, indent=2) + "\n")
    try:
        run("adapter-install", command + adapter_versions + ["clean", "install"], adapter)
    finally:
        adapter_compatibility.assert_adapter_unchanged(adapter, compatibility)
        compatibility_path.write_text(json.dumps(compatibility, indent=2) + "\n")
    adapter_compatibility.record_test_results(adapter, compatibility)
    compatibility_path.write_text(json.dumps(compatibility, indent=2) + "\n")
    result = {"pins": pins, "builtWithJava": str(args.java_home),
              "adapterCompatibility": compatibility, "examples": {}}
    result["examples"] = verify_standalone(args.work, args.java_home, run, command,
                                            core / "target" / artifact_names.project_jar(core / "pom.xml"),
                                            adapter / "target" / artifact_names.project_jar(adapter / "pom.xml"),
                                            framework_jar)
    (args.work / "RESULT.json").write_text(json.dumps(result, indent=2) + "\n")
    print("Verified all selected standalone examples and their runtime artifacts.")


def verify_standalone(work, java_home, run, command, core_jar, adapter_jar, framework_jar):
    """Build dependent examples against JARs in the private work repository only."""
    if "-Dmaven.repo.local=" + str(work / "repository") not in command:
        raise ValueError("Standalone examples require an isolated repository")
    results = {}
    (work / "examples").mkdir()
    shutil.copy2(ROOT / "examples/pom.xml", work / "examples/pom.xml")
    # Install local parents and upstream examples for subsequent standalone builds. Compare
    # every resolved JAR to that exact build, including transitive example dependencies.
    install = ["-Dmaven.install.skip=false", "install"]
    run("examples-parent", command + ["-N", *install], work / "examples")
    soklet = (core_jar, adapter_jar, framework_jar)
    parent = ROOT / "examples/pom.xml"
    issuer = artifact_names.example_jars(parent, "self-issued")["application"]
    backend = artifact_names.example_jars(parent, "revetsec-provider-backend-tokens")["application"]
    packaged = work / "examples"
    for name, expected in {
        "barebones-oidc": soklet,
        "playground": soklet,
        "self-issued": soklet,
        "account-lifecycle": (*soklet, packaged / "self-issued/target" / issuer),
        "delegated-refresh": (core_jar,),
        "authentication-step-up": (core_jar,),
        "passkeys-soklet": soklet,
        "provider-backend-tokens": (core_jar,),
        "provider-backend-tokens-soklet": (core_jar, framework_jar,
                                           packaged / "provider-backend-tokens/target" / backend),
    }.items():
        example = work / "examples" / name
        shutil.copytree(ROOT / "examples" / name, example,
                        ignore=shutil.ignore_patterns("target", "__pycache__"))
        goals = install if name in {"self-issued", "provider-backend-tokens"} else ["verify"]
        run(name + "-verify", command + ["clean", *goals], example)
        test_dependencies = example / "target/test-classpath.txt"
        run(name + "-test-classpath", command + ["dependency:build-classpath", "-DincludeScope=test",
            "-Dmdep.outputFile=" + str(test_dependencies)], example)
        audit_classpath = example / "target/audit-classpath.txt"
        audit_classpath.write_text(str(example / "target/classes") + os.pathsep + test_dependencies.read_text().strip())
        source_list = example / "target/audit-sources.txt"
        checker = ROOT / "verification/examples/NullabilityAudit.java"
        source_list.write_text("\n".join(str(path) for path in [
            *sorted((example / "src/main/java").rglob("*.java")),
            *sorted((example / "src/test/java").rglob("*.java")), checker]) + "\n")
        run(name + "-explicit-nullability", [str(java_home / "bin/java"), "-cp",
            audit_classpath.read_text(), str(checker), str(source_list), str(audit_classpath),
            str(example / "target/nullability-audit.json"), "21"], example)
        dependencies = [Path(x) for x in (example / "target/runtime-classpath.txt").read_text().strip().split(os.pathsep)]
        selected = {path.name: path for path in expected}
        if len(dependencies) != len(selected) or {path.name for path in dependencies} != set(selected):
            raise RuntimeError("Unexpected runtime dependencies for " + name)
        for resolved in dependencies:
            original = selected[resolved.name]
            if sha(resolved) != sha(original):
                raise RuntimeError("Runtime differs from the selected build: " + resolved.name)
            if original == framework_jar and framework_artifact.jar_coordinates(resolved) != PINS["framework"]["coordinates"]:
                raise RuntimeError("Runtime framework artifact is not " + PINS["framework"]["coordinates"])
        artifacts = [*dependencies, *sorted((example / "target").glob("*.jar"))]
        results[name] = {"directory": str(example), "runtimeDependencies": [str(x) for x in dependencies],
                                    "nullability": json.loads((example / "target/nullability-audit.json").read_text()),
                                    "artifacts": {str(x): sha(x) for x in artifacts}}
    return results


if __name__ == "__main__":
    main()
