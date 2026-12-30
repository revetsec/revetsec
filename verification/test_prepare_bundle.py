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

"""Local bundle checks with synthetic Maven output. No publishing credentials are used."""

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

SPEC = importlib.util.spec_from_file_location(
    "prepare_bundle", Path(__file__).resolve().parents[1] / "release/prepare_bundle.py")
bundle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bundle)

VERSION = "6.5.4"
FINGERPRINT = "A" * 40
PREFIX = f"com/revetsec/revetsec/{VERSION}/revetsec-{VERSION}"


def archive(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as output:
        for name, data in files.items():
            output.writestr(name, data)
    return buffer.getvalue()


def example_pom():
    project = bundle.ET.parse(bundle.ROOT / "pom.xml")
    project.find("m:version", bundle.NS).text = VERSION
    project.find("m:scm/m:tag", bundle.NS).text = f"v{VERSION}"
    return bundle.ET.tostring(project.getroot())


def component(pom, overrides=None):
    files = {
        ".jar": archive({"META-INF/maven/com.revetsec/revetsec/pom.xml": pom}),
        "-javadoc.jar": archive({"element-list": b"com.revetsec", "index.html": b"Home"}),
        "-sources.jar": archive({"Example.java": b"class Example {}"}),
        ".pom": pom,
        "-cyclonedx.json": json.dumps({"metadata": {"component": {
            "group": "com.revetsec", "name": "revetsec", "version": VERSION}}}).encode(),
    }
    files.update(overrides or {})
    contents = {}
    for ext, data in files.items():
        path = PREFIX + ext
        contents[path] = data
        contents[path + ".asc"] = b"-----BEGIN PGP SIGNATURE-----\nfixture"
        for alg in ("sha1", "sha256", "sha512", "md5"):
            contents[f"{path}.{alg}"] = hashlib.new(alg, data, usedforsecurity=False).hexdigest().encode()
    return contents


def signature_status(fingerprint=FINGERPRINT, code=0):
    return subprocess.CompletedProcess([], code, stdout=f"[GNUPG:] VALIDSIG {fingerprint} 0\n".encode())


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.pom = example_pom()
        self.files = component(self.pom)
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.directory = Path(self.work.name)
        self.output = self.directory / "release.zip"

    def read(self, files):
        return bundle.read_component(io.BytesIO(archive(files)), "revetsec", VERSION, self.pom, FINGERPRINT)

    def test_full_default_core_only_and_adapter_only(self):
        root = self.directory / "revetsec"
        projects = bundle.projects(root, bundle.MODULES)
        self.assertEqual(tuple(projects), bundle.CORE + bundle.ADAPTERS)
        self.assertEqual(tuple(bundle.projects(root, ["core"])), bundle.CORE)
        self.assertEqual(bundle.projects(root, ["revetsec-soklet"]),
                         {"revetsec-soklet": self.directory / "revetsec-soklet"})
        for values in ([], ["core", "core"], ["bogus"]):
            with self.assertRaises(ValueError):
                bundle.projects(root, values)

    def test_wrong_coordinates_snapshot_old_tags_and_unsafe_plugin_rejected(self):
        self.assertEqual(bundle.validate_pom(self.pom, "revetsec", VERSION), VERSION)
        for version in ("6.5.4-SNAPSHOT", "6.5.4-20261126.164319-5", "../a", "${version}"):
            with self.assertRaises(ValueError):
                bundle.release_version(version)
        for changed in (self.pom.replace(b"v6.5.4", b"v6.5.3"),
                        self.pom.replace(b"com.revetsec", b"com.other"),
                        self.pom.replace(b"skipUpload>true", b"skipUpload>false"),
                        self.pom.replace(b"autoPublish>false", b"autoPublish>true"),
                        self.pom.replace(b"${central.skipUpload}", b"false"),
                        self.pom.replace(b"0.12.0", b"0.11.0")):
            with self.assertRaises(ValueError):
                bundle.validate_pom(changed, "revetsec", VERSION)

    @patch.object(bundle.subprocess, "run", return_value=signature_status())
    @patch("builtins.print")
    def test_preserves_verified_bytes_and_never_overwrites(self, output, run):
        entries = self.read(self.files)
        self.assertEqual(entries, self.files)
        self.assertEqual(len(entries), 30)
        self.assertEqual(run.call_count, 5)
        for call in run.call_args_list:
            self.assertIn("--verify", call.args[0])
        bundle.write_bundle(self.output, entries)
        with zipfile.ZipFile(self.output) as result:
            self.assertEqual(result.namelist(), sorted(self.files))
            self.assertEqual({key: result.read(key) for key in result.namelist()}, self.files)
        other = self.directory / "second.zip"
        bundle.write_bundle(other, dict(reversed(list(entries.items()))))
        self.assertEqual(self.output.read_bytes(), other.read_bytes())
        self.assertIn("30 files", output.call_args_list[0].args[0])
        with self.assertRaises(FileExistsError):
            bundle.write_bundle(self.output, {"other": b"other"})
        self.assertEqual(self.output.read_bytes(), other.read_bytes())

    def test_missing_extra_and_duplicate_files(self):
        for path in (".pom.asc", "-javadoc.jar", "-sources.jar.md5", "-cyclonedx.json"):
            missing = self.files.copy()
            del missing[PREFIX + path]
            with self.assertRaisesRegex(ValueError, "missing"):
                self.read(missing)
        for extra in ("../release.zip", "com/soklet/other", "central-bundle.zip", "maven-metadata.xml"):
            with self.assertRaisesRegex(ValueError, "unexpected"):
                self.read({**self.files, extra: b"extra"})
        duplicate = io.BytesIO(archive(self.files))
        with warnings.catch_warnings(), zipfile.ZipFile(duplicate, "a") as value:
            warnings.simplefilter("ignore", UserWarning)
            value.writestr(PREFIX + ".jar", b"other")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            bundle.read_component(duplicate, "revetsec", VERSION, self.pom, FINGERPRINT)

    @patch.object(bundle.subprocess, "run", return_value=signature_status())
    def test_inconsistent_artifacts_and_checksums(self, run):
        for alg in ("md5", "sha1", "sha256", "sha512"):
            with self.assertRaisesRegex(ValueError, "checksum"):
                self.read({**self.files, PREFIX + ".jar." + alg: b"00"})
        for change, error in [
            ({".pom": b"other"}, "bundled POM"),
            ({".jar": archive({"META-INF/maven/com.revetsec/revetsec/pom.xml": b"other"})}, "embedded POM"),
            ({"-cyclonedx.json": self.files[PREFIX + "-cyclonedx.json"].replace(b"6.5.4", b"6.5.2")}, "SBOM"),
            ({"-javadoc.jar": archive({"element-list": b"a", "index.html": b"b", "a.woff": b"c"})}, "fonts"),
        ]:
            with self.assertRaisesRegex(ValueError, error):
                self.read(component(self.pom, change))

    def test_reject_unverified_wrong_and_multiple_signers(self):
        multiple = signature_status()
        multiple.stdout *= 2
        for status in (signature_status("B" * 40), signature_status(code=1), multiple):
            with patch.object(bundle.subprocess, "run", return_value=status):
                with self.assertRaisesRegex(ValueError, "signature"):
                    self.read(self.files)

    def test_preflight_before_any_build(self):
        root = self.directory / "revetsec"
        root.mkdir()
        (root / "pom.xml").write_bytes(self.pom)
        for kit in ("store-conformance", "testkit"):
            (root / kit).mkdir()
            (root / kit / "pom.xml").write_bytes(self.pom)
        with patch.object(bundle.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "revetsec-store-conformance"):
                bundle.prepare(root, VERSION, ["core"], FINGERPRINT, self.output)
            run.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_build_stops_on_first_failure_and_cannot_inherit_upload_arguments(self):
        root = self.directory / "revetsec"
        root.mkdir()
        for module, directory in bundle.projects(root, ["core"]).items():
            directory.mkdir(exist_ok=True)
            source = bundle.ROOT / directory.relative_to(root) / "pom.xml"
            project = bundle.ET.parse(source)
            project.find("m:version", bundle.NS).text = VERSION
            project.find("m:scm/m:tag", bundle.NS).text = "v" + VERSION
            project.write(directory / "pom.xml")

        def failed_build(command, cwd, env, check):
            self.assertEqual(cwd, root)
            self.assertTrue(check)
            self.assertNotIn("MAVEN_ARGS", env)
            self.assertIn("-Dcentral.skipUpload=true", command)
            self.assertIn("-Dgpg.keyname=" + FINGERPRINT + "!", command)
            self.assertEqual(command[-2:], ["clean", "deploy"])
            self.assertEqual(Path(command[command.index("-s") + 1]).read_text(), "<settings/>")
            self.assertTrue(any(c.startswith("-Dmaven.repo.local=") for c in command))
            raise subprocess.CalledProcessError(1, command)

        with (patch.dict(bundle.os.environ, MAVEN_ARGS="-Dcentral.skipUpload=false"),
              patch.object(bundle, "jdk", return_value="/jdk"),
              patch.object(bundle.subprocess, "run", side_effect=failed_build) as run,
              patch("builtins.print")):
            with self.assertRaises(subprocess.CalledProcessError):
                bundle.prepare(root, VERSION, ["core"], FINGERPRINT, self.output)
            run.assert_called_once()
        self.assertFalse(self.output.exists())

    def test_independent_adapter_uses_minimum_core_index_once(self):
        jar = archive({"element-list": b"example", "unused.html": b"unused"})

        def fetch(command, **kwargs):
            self.assertIn("-Dartifact=com.revetsec:revetsec:1.2.0:jar:javadoc", command)
            (self.directory / "revetsec-1.2.0-javadoc.jar").write_bytes(jar)

        with patch.object(bundle.subprocess, "run", side_effect=fetch) as run:
            for _ in range(2):
                links = bundle.javadoc_index("1.2.0", self.directory, ["mvn"], {})
                self.assertEqual((links / "element-list").read_bytes(), b"example")
                self.assertFalse((links / "unused.html").exists())
            run.assert_called_once()
