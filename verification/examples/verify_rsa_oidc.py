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

"""Build/run selected private-key and Entra examples from an exact authored core copy; all work stays private."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

try:
    import artifact_names
except ModuleNotFoundError:
    from verification.examples import artifact_names

ROOT = Path(__file__).resolve().parents[2]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inventory(source):
    names = sorted(set(subprocess.check_output(["git", "ls-files", "--cached", "--others",
                    "--exclude-standard", "-z"], cwd=source).decode().split("\0")) - {""})
    deleted = set(subprocess.check_output(["git", "ls-files", "--deleted", "-z"],
                    cwd=source).decode().split("\0")) - {""}
    rows = []
    for name in names:
        if name in deleted and not (source / name).exists():
            continue
        path = source / name
        if not path.is_file() or path.is_symlink() or ".." in Path(name).parts:
            raise RuntimeError("Unexpected authored source entry")
        rows.append({"path": name, "sha256": digest(path)})
    return rows



def validate_capture(capture):
    """Validate only the exact owned local software-provider scenarios; no hosted claim."""
    if (not isinstance(capture, dict) or set(capture) != {"schema", "synthetic", "hostedEntraVerified", "cases"}
            or type(capture["schema"]) is not int or capture["schema"] != 1
            or capture["synthetic"] is not True or capture["hostedEntraVerified"] is not False
            or not isinstance(capture["cases"], list)):
        raise RuntimeError("Unexpected local capture envelope")
    expected = {}
    for algorithm in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "Ed25519"):
        for audience in ("issuer", "endpoint"):
            name = "private-key-" + algorithm + "-" + audience
            expected[name] = {"case": name, "posts": 4, "independentSignaturesVerified": 4,
                "freshIdentifiers": 4, "cacheHitKeyCalls": 0, "publicJwksFetches": 1,
                "signatureProvider": "SunEC" if algorithm in {"ES256", "ES384", "Ed25519"} else "SunRsaSign",
                "passed": True}
    for mode, posts, tenant_calls, user_info_calls in (
            ("valid", 1, 2, 1), ("denied", 1, 1, 0), ("forged", 1, 0, 0),
            ("key-issuer", 1, 0, 0), ("refresh-switch", 2, 1, 0)):
        name = "entra-" + mode
        expected[name] = {"case": name, "posts": posts, "independentSignaturesVerified": posts,
            "tenantDecisionCalls": tenant_calls, "userInfoCalls": user_info_calls, "passed": True}
    for role in ("token", "refresh", "introspection", "revocation"):
        name = "legacy-metadata-" + role
        expected[name] = {"case": name, "credentialPosts": 0, "keySnapshots": 1,
            "outcome": "CLIENT_ASSERTION_ENDPOINT_MISMATCH", "passed": True}
    for algorithm in ("RS256", "ES256", "ES384", "Ed25519"):
        name = "mismatched-private-" + algorithm
        expected[name] = {"case": name, "credentialPosts": 0, "keySnapshots": 1,
            "outcome": "CLIENT_ASSERTION_KEY_PAIR_MISMATCH", "passed": True}
    seen = set()
    for row in capture["cases"]:
        if not isinstance(row, dict) or not isinstance(row.get("case"), str):
            raise RuntimeError("Unexpected local capture case")
        name = row["case"]
        if name in seen or name not in expected or set(row) != set(expected[name]):
            raise RuntimeError("Missing, duplicate or unexpected local capture case")
        seen.add(name)
        for key, value in expected[name].items():
            if type(row[key]) is not type(value) or row[key] != value:
                raise RuntimeError("Local capture assertion does not match the selected profile")
    if seen != set(expected):
        raise RuntimeError("Missing local capture cases")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--maven", type=Path, required=True)
    parser.add_argument("--java-home", type=Path, required=True)
    parser.add_argument("--core-source", type=Path, required=True)
    parser.add_argument("--repository-tail", type=Path)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    args.core_source = args.core_source.resolve()
    if (not args.work.is_absolute() or args.work.exists() or not args.maven.is_file()
            or not (args.java_home / "bin/keytool").is_file()
            or args.work.is_relative_to(args.core_source)):
        parser.error("Use new absolute private work outside core and existing toolchain paths")
    args.work.mkdir(mode=0o700, parents=True)
    rows = inventory(args.core_source)
    (args.work / "SOURCE-INVENTORY.json").write_text(json.dumps(rows, indent=2) + "\n")
    core = args.work / "core"
    for row in rows:
        target = core / row["path"]; target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(args.core_source / row["path"], target)
    shutil.copytree(args.core_source / ".git", core / ".git")
    if inventory(core) != rows:
        raise RuntimeError("Private core copy changed")
    example = args.work / "example"
    # Read the example from the same frozen input as the library, never from another checkout.
    shutil.copytree(core / "examples/rsa-oidc", example)
    shutil.copy2(core / "examples/pom.xml", args.work / "pom.xml")
    env = {**os.environ, "JAVA_HOME": str(args.java_home), "PATH": str(args.java_home / "bin") + os.pathsep + os.environ["PATH"]}
    records = []

    def run(label, command, cwd):
        command = [str(x) for x in command]
        with (args.work / (label + ".log")).open("w") as log:
            code = subprocess.run(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                  stdout=log, stderr=subprocess.STDOUT).returncode
        records.append({"label": label, "command": command, "cwd": str(cwd), "exit": code})
        (args.work / "COMMANDS.json").write_text(json.dumps(records, indent=2) + "\n")
        if code:
            raise RuntimeError("Example step failed: " + label + "; see private log")

    command = [args.maven, "-B", "-ntp", "-Dmaven.repo.local=" + str(args.work / "repository"), "-Dmaven.javadoc.skip=true"]
    if args.offline: command.append("-o")
    if args.repository_tail: command.append("-Dmaven.repo.local.tail=" + str(args.repository_tail.resolve()))
    run("core-install", command + ["-DskipTests", "clean", "install"], core)
    store = args.work / "private-tls/fixture.p12"; store.parent.mkdir(mode=0o700)
    run("private-tls", [args.java_home / "bin/keytool", "-genkeypair", "-noprompt", "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048",
        "-sigalg", "SHA256withRSA", "-dname", "CN=localhost", "-ext", "SAN=dns:localhost,ip:127.0.0.1", "-validity", "2",
        "-storetype", "PKCS12", "-keystore", store, "-storepass", "changeit", "-keypass", "changeit"], args.work)
    run("example-verify", command + ["-Dexample.tlsStore=" + str(store), "clean", "verify"], example)
    test_cp = example / "target/test-classpath.txt"
    run("test-classpath", command + ["dependency:build-classpath", "-DincludeScope=test", "-Dmdep.outputFile=" + str(test_cp)], example)
    audit_cp = example / "target/audit-classpath.txt"
    audit_cp.write_text(str(example / "target/classes") + os.pathsep + test_cp.read_text().strip())
    checker = core / "verification/examples/NullabilityAudit.java"
    source_list = example / "target/audit-sources.txt"
    source_list.write_text("\n".join(str(p) for p in [*sorted((example / "src").rglob("*.java")), checker]) + "\n")
    run("explicit-nullability", [args.java_home / "bin/java", "-cp", audit_cp.read_text(), checker, source_list, audit_cp, example / "target/nullability-audit.json"], example)
    runtime = [Path(x) for x in (example / "target/runtime-classpath.txt").read_text().strip().split(os.pathsep)]
    if len(runtime) != 1 or runtime[0].name != artifact_names.project_jar(core / "pom.xml"):
        raise RuntimeError("Example runtime must contain exactly the core dependency JAR")
    cp = os.pathsep.join([str(example / "target/test-classes"), str(example / "target/classes"), test_cp.read_text().strip()])
    run("redacted-capture", [args.java_home / "bin/java", "-Dexample.tlsStore=" + str(store), "-cp", cp,
        "example.rsa.ExampleChecksTests", args.work / "CAPTURE.json"], example)
    capture = json.loads((args.work / "CAPTURE.json").read_text())
    validate_capture(capture)
    if inventory(core) != rows or inventory(args.core_source) != rows:
        raise RuntimeError("Authored source changed during the build")
    artifacts = [*runtime, *sorted((example / "target").glob("*.jar"))]
    result = {"status": "PASS", "sourceInventorySha256": digest(args.work / "SOURCE-INVENTORY.json"),
              "runtimeDependencies": [str(p) for p in runtime], "artifacts": {str(p): digest(p) for p in artifacts},
              "nullability": json.loads((example / "target/nullability-audit.json").read_text()),
              "captureSha256": digest(args.work / "CAPTURE.json"), "hostedEntraVerified": False}
    (args.work / "RESULT.json").write_text(json.dumps(result, indent=2) + "\n")
    print("Private-key/OIDC example built, tested, attributed and independently run; runtime dependency: core only.")


if __name__ == "__main__":
    main()
