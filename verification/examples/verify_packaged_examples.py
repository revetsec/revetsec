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
# The files that decide what each pinned source builds. Examples use core's test kit in their tests.
ARTIFACT_PATHS = {"core": ["pom.xml", "src/main", "testkit/pom.xml", "testkit/src/main"],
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
    # The examples' tests use the kit built from the same core source.
    run("testkit-install", command + ["-f", "testkit/pom.xml", "-DskipTests", "clean", "install"], core)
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
    (args.work / "examples").mkdir()
    shutil.copy2(ROOT / "examples/pom.xml", args.work / "examples/pom.xml")
    for name in ("barebones-oidc", "playground"):
        example = args.work / "examples" / name
        shutil.copytree(ROOT / "examples" / name, example,
                        ignore=shutil.ignore_patterns("target", "__pycache__"))
        run(name + "-verify", command + ["clean", "verify"], example)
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
        run(name + "-explicit-nullability", [str(args.java_home / "bin/java"), "-cp",
            audit_classpath.read_text(), str(checker), str(source_list), str(audit_classpath),
            str(example / "target/nullability-audit.json"), "21"], example)
        dependencies = [Path(x) for x in (example / "target/runtime-classpath.txt").read_text().strip().split(os.pathsep)]
        expected = {artifact_names.project_jar(core / "pom.xml"), artifact_names.project_jar(adapter / "pom.xml"),
                    "soklet-" + pins["framework"]["version"] + ".jar"}
        if len(dependencies) != 3 or {x.name for x in dependencies} != expected:
            raise RuntimeError("Unexpected runtime dependencies for " + name)
        for built in (core, adapter):
            name_in_repo = artifact_names.project_jar(built / "pom.xml")
            resolved = next(path for path in dependencies if path.name == name_in_repo)
            if sha(resolved) != sha(built / "target" / name_in_repo):
                raise RuntimeError("Runtime differs from the selected build: " + name_in_repo)
        framework_dependency = next(x for x in dependencies if x.name.startswith("soklet-"))
        if framework_artifact.jar_coordinates(framework_dependency) != pins["framework"]["coordinates"]:
            raise RuntimeError("Runtime framework artifact is not " + pins["framework"]["coordinates"])
        artifacts = [*dependencies, *sorted((example / "target").glob("*.jar"))]
        result["examples"][name] = {"directory": str(example), "runtimeDependencies": [str(x) for x in dependencies],
                                    "nullability": json.loads((example / "target/nullability-audit.json").read_text()),
                                    "artifacts": {str(x): sha(x) for x in artifacts}}
    (args.work / "RESULT.json").write_text(json.dumps(result, indent=2) + "\n")
    print("Both examples built and tested; runtime has only core, adapter and declared Soklet dependency JARs.")


if __name__ == "__main__":
    main()
