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

"""Seeded policy tests for verify-central-consumers.py."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET


DIRECTORY = Path(__file__).resolve().parent
SCRIPT = DIRECTORY / "verify-central-consumers.py"
SPEC = importlib.util.spec_from_file_location("verify_central_consumers", SCRIPT)
VERIFIER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFIER)


class CentralConsumerTests(unittest.TestCase):
	def setUp(self):
		self.temporary = tempfile.TemporaryDirectory()
		self.addCleanup(self.temporary.cleanup)
		self.root = Path(self.temporary.name)

	def test_every_release_component_has_an_exact_consumer_spec(self):
		for component in VERIFIER.COMPONENTS:
			with self.subTest(component=component):
				spec = VERIFIER.component_spec(component, "1.0.0", "4.0.0")
				self.assertEqual(spec["coordinates"], f"com.revetsec:{component}:1.0.0")
				self.assertEqual(spec["dependencies"][0], spec["coordinates"])
				self.assertGreaterEqual(len(spec["classes"]), 3)

	def test_adapter_consumer_can_use_its_minimum_or_a_newer_compatible_core(self):
		for selected in ("1.0.0", "1.1.0"):
			spec = VERIFIER.component_spec("revetsec-servlet-jakarta", "1.0.1", core_version=selected,
				minimum_core_version="1.0.0")
			self.assertEqual(spec["coordinates"], "com.revetsec:revetsec-servlet-jakarta:1.0.1")
			self.assertEqual(spec["dependencies"][1], f"com.revetsec:revetsec:{selected}")
			self.assertEqual(spec["minimumCoreVersion"], "1.0.0")
		for selected in ("0.9.0", "2.0.0"):
			with self.assertRaises(VERIFIER.ConsumerPolicyError):
				VERIFIER.component_spec("revetsec-servlet-jakarta", "1.0.1", core_version=selected,
					minimum_core_version="1.0.0")

	def test_store_kit_resolves_its_core_and_junit_from_its_own_pom(self):
		spec = VERIFIER.component_spec(VERIFIER.STORE_KIT, "1.1.0")
		self.assertEqual(spec["dependencies"], ["com.revetsec:revetsec-store-conformance:1.1.0"])
		self.assertEqual(set(spec["classpath"]), {
			spec["coordinates"], "com.revetsec:revetsec:1.1.0", "org.junit.jupiter:junit-jupiter-api:6.1.3",
			"org.junit.platform:junit-platform-commons:6.1.3", "org.apiguardian:apiguardian-api:1.1.2",
			"org.opentest4j:opentest4j:1.3.0", "org.jspecify:jspecify:1.0.0",
		})
		VERIFIER.write_consumer_sources(self.root, spec, VERIFIER.CANONICAL_REPOSITORIES[0])
		consumer_pom = ET.parse(self.root / "pom.xml")
		self.assertEqual(consumer_pom.findall("m:dependencies/m:dependency/m:artifactId", VERIFIER.MAVEN_NS)[0].text,
			VERIFIER.STORE_KIT)
		self.assertEqual(len(consumer_pom.findall("m:dependencies/m:dependency", VERIFIER.MAVEN_NS)), 1)
		declarations = [line.strip() for line in (self.root / "build.gradle").read_text().splitlines()
		                if line.strip().startswith("implementation ")]
		self.assertEqual(declarations, [f'implementation "{spec["coordinates"]}"'])
		with self.assertRaises(VERIFIER.ConsumerPolicyError):
			VERIFIER.component_spec(VERIFIER.STORE_KIT, "1.1.0", core_version="1.1.1")

	def test_store_kit_pom_must_publish_matching_core_and_junit_compile_dependencies(self):
		spec = VERIFIER.component_spec(VERIFIER.STORE_KIT, "1.1.0")
		tree = ET.parse(DIRECTORY.parent / "store-conformance" / "pom.xml")
		tree.find("m:version", VERIFIER.MAVEN_NS).text = "1.1.0"
		path = self.root / "kit.pom"
		tree.write(path)
		expected = {
			"com.revetsec:revetsec": {"version": "1.1.0", "scope": "compile"},
			"org.junit.jupiter:junit-jupiter-api": {"version": "6.1.3", "scope": "compile"},
		}
		self.assertEqual(VERIFIER.verify_component_pom(path, spec), expected)
		for dependency in tree.findall("m:dependencies/m:dependency", VERIFIER.MAVEN_NS):
			if VERIFIER.pom_text(dependency, "m:scope") == "provided":
				continue
			version = dependency.find("m:version", VERIFIER.MAVEN_NS)
			correct = version.text
			version.text = "1.0.0"
			tree.write(path)
			with self.assertRaisesRegex(VERIFIER.ConsumerPolicyError, "functional dependencies differ"):
				VERIFIER.verify_component_pom(path, spec)
			version.text = correct
		# Moving a transitive library to a direct dependency leaves the same seven JARs.
		dependencies = tree.find("m:dependencies", VERIFIER.MAVEN_NS)
		extra = ET.fromstring(f'<dependency xmlns="{VERIFIER.MAVEN_NAMESPACE}"><groupId>org.jspecify</groupId>'
		                      '<artifactId>jspecify</artifactId><version>1.0.0</version></dependency>')
		dependencies.append(extra)
		tree.write(path)
		with self.assertRaisesRegex(VERIFIER.ConsumerPolicyError, "functional dependencies differ"):
			VERIFIER.verify_component_pom(path, spec)

	def test_soklet_adapter_requires_a_literal_qualified_version(self):
		for value in (None, "4.0.0-SNAPSHOT", "${soklet.version}"):
			with self.subTest(value=value), self.assertRaises(VERIFIER.ConsumerPolicyError):
				VERIFIER.component_spec("revetsec-soklet", "1.0.0", value)

	def test_snapshot_component_version_is_rejected(self):
		with self.assertRaises(VERIFIER.ConsumerPolicyError):
			VERIFIER.component_spec("revetsec", "1.0.0-SNAPSHOT")

	def test_maven_path_separator_classpath_is_exact(self):
		first = self.root / "a.jar"
		second = self.root / "b.jar"
		first.write_bytes(b"a")
		second.write_bytes(b"b")
		classpath = self.root / "classpath.txt"
		classpath.write_text(f"{first}{os.pathsep}{second}", encoding="utf-8")
		result = VERIFIER.require_exact_classpath(
			classpath, {"a:one:1": first, "b:two:2": second}, "Maven runtime",
			separator=os.pathsep,
		)
		self.assertEqual(result, ["a:one:1", "b:two:2"])

	def test_extra_classpath_artifact_is_rejected(self):
		first = self.root / "a.jar"
		extra = self.root / "extra.jar"
		first.write_bytes(b"a")
		extra.write_bytes(b"extra")
		classpath = self.root / "classpath.txt"
		classpath.write_text(f"{first}\n{extra}\n", encoding="utf-8")
		with self.assertRaises(VERIFIER.ConsumerPolicyError) as raised:
			VERIFIER.require_exact_classpath(classpath, {"a:one:1": first}, "Gradle runtime")
		self.assertIn("classpath differs", str(raised.exception))

	def test_component_pom_must_bind_exact_provided_dependencies(self):
		spec = VERIFIER.component_spec("revetsec-servlet-jakarta", "1.0.0")
		pom = self.root / "component.pom"
		pom.write_text("""<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>com.revetsec</groupId><artifactId>revetsec-servlet-jakarta</artifactId><version>1.0.0</version>
  <properties><revetsec.version>1.0.0</revetsec.version><jakarta.servlet.version>6.1.0</jakarta.servlet.version></properties>
  <dependencies>
    <dependency><groupId>com.revetsec</groupId><artifactId>revetsec</artifactId><version>${revetsec.version}</version><scope>provided</scope></dependency>
    <dependency><groupId>jakarta.servlet</groupId><artifactId>jakarta.servlet-api</artifactId><version>${jakarta.servlet.version}</version><scope>provided</scope></dependency>
  </dependencies>
</project>""", encoding="utf-8")
		self.assertEqual(len(VERIFIER.verify_component_pom(pom, spec)), 2)
		pom.write_text(
			pom.read_text(encoding="utf-8").replace(
				"<jakarta.servlet.version>6.1.0</jakarta.servlet.version>",
				"<jakarta.servlet.version>6.0.0</jakarta.servlet.version>",
			),
			encoding="utf-8",
		)
		with self.assertRaises(VERIFIER.ConsumerPolicyError) as raised:
			VERIFIER.verify_component_pom(pom, spec)
		self.assertIn("functional dependencies differ", str(raised.exception))

	def make_receipt(self, repository_url=None):
		repository_url = repository_url or VERIFIER.CANONICAL_REPOSITORIES[0]
		spec = VERIFIER.component_spec("revetsec", "1.0.0")
		repository = self.root / "repository"
		paths = VERIFIER.artifact_paths(repository, spec["coordinates"])
		paths["jar"].parent.mkdir(parents=True)
		paths["jar"].write_bytes(b"jar")
		paths["pom"].write_bytes(b"pom")
		group_id, artifact_id, version = spec["coordinates"].split(":")
		prefix = f"{artifact_id}-{version}"
		payloads = {
			f"{prefix}.pom", f"{prefix}.jar", f"{prefix}-sources.jar",
			f"{prefix}-javadoc.jar", f"{prefix}-cyclonedx.json",
		}
		base = f"{repository_url}/{group_id.replace('.', '/')}/{artifact_id}/{version}"
		files = {
			name: {
				"url": f"{base}/{name}",
				"sha256": (
					VERIFIER.sha256(paths["jar"]) if name == f"{prefix}.jar"
					else VERIFIER.sha256(paths["pom"]) if name == f"{prefix}.pom"
					else "1" * 64
				),
			}
			for name in payloads | {f"{name}.asc" for name in payloads}
		}
		receipt = {
			"schema": "revetsec.central-publication-verification.v1",
			"verifiedAt": "2026-11-13T23:00:00Z",
			"coordinates": spec["coordinates"],
			"repository": repository_url,
			"approvedBundle": {"path": "/release/central-bundle.zip", "sha256": "2" * 64},
			"files": files,
			"signaturesVerified": True,
			"signingFingerprint": "A" * 40,
			"exactBundleContent": True,
		}
		path = self.root / "central.json"
		path.write_text(json.dumps(receipt), encoding="utf-8")
		return path, spec, paths, receipt

	def test_central_receipt_binds_resolved_component_bytes(self):
		path, spec, paths, _ = self.make_receipt(VERIFIER.CANONICAL_REPOSITORIES[1])
		receipt, digest = VERIFIER.read_central_receipt(path, spec)
		self.assertEqual(digest, hashlib.sha256(path.read_bytes()).hexdigest())
		VERIFIER.verify_resolved_bytes(receipt, paths)
		VERIFIER.write_consumer_sources(self.root, spec, receipt["repository"])
		self.assertIn(receipt["repository"], (self.root / "settings.xml").read_text())

	def test_rehashed_wrong_component_is_rejected(self):
		path, spec, paths, receipt = self.make_receipt()
		name = "revetsec-1.0.0.jar"
		receipt["files"][name]["sha256"] = "9" * 64
		path.write_text(json.dumps(receipt), encoding="utf-8")
		with self.assertRaises(VERIFIER.ConsumerPolicyError) as raised:
			parsed, _ = VERIFIER.read_central_receipt(path, spec)
			VERIFIER.verify_resolved_bytes(parsed, paths)
		self.assertIn("differs from the signed Central receipt", str(raised.exception))

	def test_incomplete_central_receipt_is_rejected(self):
		path, spec, paths, receipt = self.make_receipt()
		receipt["files"].pop("revetsec-1.0.0.jar.asc")
		path.write_text(json.dumps(receipt), encoding="utf-8")
		with self.assertRaises(VERIFIER.ConsumerPolicyError) as raised:
			VERIFIER.verify_consumers(SimpleNamespace(component="revetsec", version="1.0.0", soklet_version=None,
				core_version=None, minimum_core_version=None, central_receipt=path))
		self.assertIn("exact payload and signature set", str(raised.exception))

	def test_untrusted_origin_and_cross_origin_file_are_rejected(self):
		path, spec, _, receipt = self.make_receipt()
		receipt["files"]["revetsec-1.0.0.pom"]["url"] = receipt["files"]["revetsec-1.0.0.pom"]["url"].replace(
			"repo.maven.apache.org", "repo1.maven.org"
		)
		path.write_text(json.dumps(receipt))
		with self.assertRaisesRegex(VERIFIER.ConsumerPolicyError, "entry is invalid"):
			VERIFIER.read_central_receipt(path, spec)
		receipt["repository"] = "https://mirror.example/maven2"
		path.write_text(json.dumps(receipt))
		with self.assertRaisesRegex(VERIFIER.ConsumerPolicyError, "canonical release"):
			VERIFIER.read_central_receipt(path, spec)

	def test_wrong_resolved_bytes_stop_before_compilation(self):
		path, spec, _, _ = self.make_receipt(VERIFIER.CANONICAL_REPOSITORIES[1])
		java_home = self.root / "jdk"
		(java_home / "bin").mkdir(parents=True)
		(java_home / "bin" / "java").touch()
		gradle = self.root / "gradle.zip"
		gradle.touch()
		work = self.root / "work"
		arguments = SimpleNamespace(component="revetsec", version="1.0.0", soklet_version=None,
			core_version=None, minimum_core_version=None, central_receipt=path, java_home=java_home,
			gradle_distribution=gradle, work_directory=work, maven="mvn")

		def resolve(command, env, description):
			self.assertTrue(command[-1].endswith(":resolve"))
			settings = (work / "consumer" / "settings.xml").read_text()
			self.assertIn(VERIFIER.CANONICAL_REPOSITORIES[1], settings)
			paths = VERIFIER.artifact_paths(work / "maven-repository", spec["coordinates"])
			paths["jar"].parent.mkdir(parents=True)
			paths["jar"].write_bytes(b"other jar")
			paths["pom"].write_bytes(b"pom")

		with patch.object(VERIFIER.PACKAGED, "check_gradle_distribution_digest"), \
			patch.object(VERIFIER.PACKAGED, "run", side_effect=resolve) as runner:
			with self.assertRaisesRegex(VERIFIER.ConsumerPolicyError, "differs from the signed Central receipt"):
				VERIFIER.verify_consumers(arguments)
			runner.assert_called_once()

	def test_generated_consumers_use_only_canonical_repository_input(self):
		spec = VERIFIER.component_spec("revetsec-servlet-jakarta", "1.0.0")
		consumer = self.root / "consumer"
		consumer.mkdir()
		VERIFIER.write_consumer_sources(consumer, spec, VERIFIER.CANONICAL_REPOSITORIES[0])
		settings = (consumer / "settings.xml").read_text(encoding="utf-8")
		self.assertIn(VERIFIER.CANONICAL_REPOSITORIES[0], settings)
		self.assertIn("<mirrorOf>*</mirrorOf>", settings)
		self.assertNotIn("password", settings.lower())
		java = (consumer / "src/main/java/example/ReleasedConsumer.java").read_text(encoding="utf-8")
		for class_name in spec["classes"]:
			self.assertIn(f"{class_name}.class", java)

	def test_consumer_receipt_is_create_new(self):
		path = self.root / "consumer.json"
		VERIFIER.write_receipt(path, {"result": "PASS"})
		with self.assertRaises(VERIFIER.ConsumerPolicyError) as raised:
			VERIFIER.write_receipt(path, {"result": "PASS"})
		self.assertIn("already exists", str(raised.exception))


if __name__ == "__main__":
	unittest.main()
