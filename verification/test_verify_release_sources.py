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

"""Four-repository source-set tests for verify-release-sources.py."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock


DIRECTORY = Path(__file__).resolve().parent
SCRIPT = DIRECTORY / "verify-release-sources.py"
SPEC = importlib.util.spec_from_file_location("verify_release_sources", SCRIPT)
VERIFIER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFIER)


class ReleaseSourcesTests(unittest.TestCase):
	def setUp(self):
		self.temporary = tempfile.TemporaryDirectory()
		self.addCleanup(self.temporary.cleanup)
		self.workspace = Path(self.temporary.name)

	def pom(self, repository, artifact_id, phase, core_version=None, soklet_version=None):
		version = "1.1.0" if phase == "release" else "1.1.0-SNAPSHOT"
		tag = "<tag>v1.1.0</tag>" if phase == "release" else ""
		properties = []
		dependencies = []
		if core_version is not None:
			properties.append(f"<revetsec.version>{core_version}</revetsec.version>")
			dependencies.append("""
    <dependency><groupId>com.revetsec</groupId><artifactId>revetsec</artifactId>
      <version>${revetsec.version}</version><scope>provided</scope></dependency>""")
		if soklet_version is not None:
			properties.append(f"<soklet.version>{soklet_version}</soklet.version>")
			dependencies.append("""
    <dependency><groupId>com.soklet</groupId><artifactId>soklet</artifactId>
      <version>${soklet.version}</version><scope>provided</scope></dependency>""")
		if repository == "revetsec-servlet-jakarta":
			properties.append("<jakarta.servlet.version>6.1.0</jakarta.servlet.version>")
			dependencies.append("""
    <dependency><groupId>jakarta.servlet</groupId><artifactId>jakarta.servlet-api</artifactId>
      <version>${jakarta.servlet.version}</version><scope>provided</scope></dependency>""")
		if repository == "revetsec-servlet-javax":
			properties.append("<javax.servlet.version>4.0.1</javax.servlet.version>")
			dependencies.append("""
    <dependency><groupId>javax.servlet</groupId><artifactId>javax.servlet-api</artifactId>
      <version>${javax.servlet.version}</version><scope>provided</scope></dependency>""")
		return f"""<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion><groupId>com.revetsec</groupId>
  <artifactId>{artifact_id}</artifactId><version>{version}</version>
  <properties>{''.join(properties)}</properties>
  <dependencies>{''.join(dependencies)}</dependencies>
  <scm><url>https://github.com/revetsec/{repository}</url>{tag}</scm>
</project>
"""

	def install_readme(self, repository, version="1.1.0", core="1.1.0"):
		items = [("com.revetsec", repository, version, "compile")]
		if repository != "revetsec":
			items.append(("com.revetsec", "revetsec", core, "compile"))
			items.append({
				"revetsec-soklet": ("com.soklet", "soklet", "4.0.0", "compile"),
				"revetsec-servlet-jakarta": ("jakarta.servlet", "jakarta.servlet-api", "6.1.0", "provided"),
				"revetsec-servlet-javax": ("javax.servlet", "javax.servlet-api", "4.0.1", "provided"),
			}[repository])
		xml, gradle = [], []
		for group, artifact, ver, scope in items:
			xml.append(f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
				f"<version>{ver}</version><scope>{scope}</scope></dependency>")
			config = "compileOnly" if scope == "provided" else "implementation"
			gradle.append(f"{config} '{group}:{artifact}:{ver}'")
		return "### Installation\n\n```xml\n" + "\n".join(xml) + "\n```\n\n```groovy\n" + "\n".join(gradle) + "\n```\n"

	def write_kit(self, version):
		kit = self.workspace / "revetsec/store-conformance"
		(kit / "consumer").mkdir(parents=True)
		def dependency(artifact, version, scope):
			return (f"<dependency><groupId>com.revetsec</groupId><artifactId>{artifact}</artifactId>"
				f"<version>{version}</version><scope>{scope}</scope></dependency>")

		def project(artifact, dep):
			return (f'<project xmlns="{VERIFIER.NAMESPACE}"><groupId>com.revetsec</groupId>'
				f"<artifactId>{artifact}</artifactId><version>{version}</version>"
				"<properties><revetsec.version>${project.version}</revetsec.version></properties>"
				"<scm><url>https://github.com/revetsec/revetsec</url><tag>v1.1.0</tag></scm>"
				f"<dependencies>{dep}</dependencies></project>")

		artifact = "revetsec-store-conformance"
		(kit / "pom.xml").write_text(project(artifact, dependency("revetsec", "${revetsec.version}", "compile")))
		(kit / "consumer/pom.xml").write_text(project("example", dependency(artifact, "${project.version}", "test")))
		(kit / "README.md").write_text("```xml\n" + dependency(artifact, version, "test") + "\n```\n")

	def write_workspace(self, phase):
		project_version = "1.1.0" if phase == "release" else "1.1.0-SNAPSHOT"
		for repository, artifact_id in VERIFIER.REPOSITORIES.items():
			path = self.workspace / repository
			path.mkdir()
			(path / "README.md").write_text(self.install_readme(repository))
			core_version = None if repository == "revetsec" else project_version
			soklet_version = "4.0.0" if repository == "revetsec-soklet" else None
			(path / "pom.xml").write_text(
				self.pom(repository, artifact_id, phase, core_version, soklet_version),
				encoding="utf-8",
			)
			if phase == "release":
				changelog = "# Changelog\n\n## 1.1.0 (2026-11-13)\n\nRelease.\n"
			else:
				changelog = "# Changelog\n\n## Unreleased\n\nThe version is `1.1.0-SNAPSHOT`.\n"
			(path / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
			if repository != "revetsec":
				workflow = path / ".github" / "workflows"
				workflow.mkdir(parents=True)
				(workflow / "ci.yml").write_text(
					"env:\n  REVETSEC_CORE_SHA: '" + "a" * 40 + "'\n", encoding="utf-8"
				)
		self.write_kit(project_version)
		release = self.workspace / "revetsec" / "release"
		release.mkdir()
		template = {
			"schema": "revetsec.release-record.v5",
			"version": "1.1.0",
			"disposition": "TEMPLATE",
			"releasePlan": {
				name: (
					{"version": "1.1.0", "publish": True} if name == "revetsec" else
					{"version": "1.1.0", "publish": True, "minimumCoreVersion": "1.1.0"}
				) for name in VERIFIER.REPOSITORIES
			},
			"repositories": [
				{"name": name, "tag": "v1.1.0"} for name in VERIFIER.REPOSITORIES
			],
			"components": [
				{
					"repository": name,
					"coordinates": f"com.revetsec:{artifact_id}:1.1.0",
				}
				for name, artifact_id in VERIFIER.REPOSITORIES.items()
			] + [{"repository": "revetsec", "coordinates": "com.revetsec:revetsec-store-conformance:1.1.0"}],
			"externalDependencies": [{
				"coordinates": "com.soklet:soklet:4.0.0",
			}],
		}
		(release / "RELEASE_RECORD.template.json").write_text(
			json.dumps(template), encoding="utf-8"
		)
		if phase == "release":
			(release / "SECURITY_CLAIMS_AUDIT.md").write_text(
				"# Revetsec 1.1.0 security claims audit\n\n## Approved\n\nA.\n\n## Narrowed\n\nN.\n\n## Rejected\n\nR.\n",
				encoding="utf-8",
			)

	def verify(self, phase, **options):
		with mock.patch.object(VERIFIER, "require_git_state", return_value="a" * 40):
			return VERIFIER.verify_source_set(self.workspace, "1.1.0", phase, **options)

	def test_coherent_snapshot_source_set_passes(self):
		self.write_workspace("snapshot")
		result = self.verify("snapshot")
		self.assertTrue(result["sourceSetCoherent"])
		self.assertEqual(
			result["externalDependencies"][0]["coordinates"],
			"com.soklet:soklet:4.0.0",
		)

	def test_coherent_release_source_set_passes(self):
		self.write_workspace("release")
		result = self.verify("release", require_clean=True, require_tag=True)
		self.assertEqual(result["phase"], "release")
		self.assertEqual(len(result["repositories"]), 4)

	def test_stale_installation_dependency_in_either_tool(self):
		self.write_workspace("release")
		name = "revetsec-servlet-jakarta"
		path = self.workspace / name / "README.md"
		readme = path.read_text()
		for original, stale in (("<version>1.1.0", "<version>0.9.0"), ("revetsec:1.1.0'", "revetsec:0.9.0'"),
				("servlet-api:6.1.0", "servlet-api:6.0.0"), ("compileOnly", "implementation")):
			with self.subTest(original=original):
				path.write_text(readme.replace(original, stale, 1))
				with self.assertRaisesRegex(VERIFIER.SourcePolicyError, "installation dependencies"):
					self.verify("release")

	def test_standalone_adapter_patch_against_released_core(self):
		self.write_workspace("release")
		name = "revetsec-servlet-jakarta"
		(self.workspace / name / "README.md").write_text(self.install_readme(name, "1.1.1"))
		path = self.workspace / name / "pom.xml"
		path.write_text(path.read_text().replace("<version>1.1.0</version>", "<version>1.1.1</version>", 1)
			.replace("<tag>v1.1.0</tag>", "<tag>v1.1.1</tag>"))
		(self.workspace / name / "CHANGELOG.md").write_text("## 1.1.1 (2026-11-19)\n")
		template = json.loads((self.workspace / "revetsec/release/RELEASE_RECORD.template.json").read_text())
		template["version"] = "1.1.1"
		plan = {}
		for repository, component in zip(template["repositories"], template["components"]):
			repo = repository["name"]
			publishing = repo == name
			version = "1.1.1" if publishing else "1.1.0"
			plan[repo] = {"version": version, "publish": publishing}
			if repo != "revetsec":
				plan[repo]["minimumCoreVersion"] = "1.1.0"
			repository["tag"] = "v" + version
			component["coordinates"] = f"com.revetsec:{repo}:{version}"
		template["releasePlan"] = plan
		record_path = self.workspace / "adapter-release.json"
		record_path.write_text(json.dumps(template))
		claims = self.workspace / "adapter-claims.md"
		core_claims = self.workspace / "revetsec/release/SECURITY_CLAIMS_AUDIT.md"
		claims.write_text(core_claims.read_text().replace("1.1.0", "1.1.1"))
		with mock.patch.object(VERIFIER, "require_git_state", return_value="a" * 40):
			with self.assertRaisesRegex(VERIFIER.SourcePolicyError, "requires --claims-audit"):
				VERIFIER.verify_source_set(self.workspace, "1.1.1", "release", True, True, record_path)
			with self.assertRaisesRegex(VERIFIER.SourcePolicyError, "does not identify release 1.1.1"):
				VERIFIER.verify_source_set(self.workspace, "1.1.1", "release", True, True, record_path, core_claims)
			report = VERIFIER.verify_source_set(self.workspace, "1.1.1", "release", True, True, record_path, claims)
		self.assertEqual(report["repositories"][name]["coordinates"], f"com.revetsec:{name}:1.1.1")
		self.assertEqual(report["repositories"]["revetsec"]["coordinates"], "com.revetsec:revetsec:1.1.0")

	def test_adapter_snapshot_core_in_release_is_rejected(self):
		self.write_workspace("release")
		path = self.workspace / "revetsec-servlet-jakarta" / "pom.xml"
		path.write_text(
			path.read_text(encoding="utf-8").replace(
				"<revetsec.version>1.1.0</revetsec.version>",
				"<revetsec.version>1.1.0-SNAPSHOT</revetsec.version>",
			),
			encoding="utf-8",
		)
		with self.assertRaises(VERIFIER.SourcePolicyError) as raised:
			self.verify("release")
		self.assertIn("exact core source-set version", str(raised.exception))

	def test_release_without_security_claims_audit_is_rejected(self):
		self.write_workspace("release")
		(self.workspace / "revetsec" / "release" / "SECURITY_CLAIMS_AUDIT.md").unlink()
		with self.assertRaises(VERIFIER.SourcePolicyError) as raised:
			self.verify("release")
		self.assertIn("security claims audit is missing", str(raised.exception))

	def test_servlet_platform_version_drift_is_rejected(self):
		self.write_workspace("snapshot")
		path = self.workspace / "revetsec-servlet-jakarta" / "pom.xml"
		path.write_text(
			path.read_text(encoding="utf-8").replace(
				"<jakarta.servlet.version>6.1.0</jakarta.servlet.version>",
				"<jakarta.servlet.version>6.0.0</jakarta.servlet.version>",
			),
			encoding="utf-8",
		)
		with self.assertRaises(VERIFIER.SourcePolicyError) as raised:
			self.verify("snapshot")
		self.assertIn("jakarta.servlet-api:6.1.0", str(raised.exception))

	def test_claims_audit_requires_each_section_as_a_heading(self):
		self.write_workspace("release")
		path = self.workspace / "revetsec/release/SECURITY_CLAIMS_AUDIT.md"
		path.write_text(path.read_text().replace("## Rejected", "See ## Rejected elsewhere."))
		with self.assertRaisesRegex(VERIFIER.SourcePolicyError, "missing ## Rejected"):
			self.verify("release")

	def test_audit_requires_content_outside_examples_and_comments(self):
		self.write_workspace("release")
		path = self.workspace / "revetsec/release/SECURITY_CLAIMS_AUDIT.md"
		original = path.read_text()
		for text in ("", "```text\nA.\n```", "<!-- A. -->"):
			with self.subTest(text=text):
				path.write_text(original.replace("\nA.\n", f"\n{text}\n"))
				with self.assertRaisesRegex(VERIFIER.SourcePolicyError, "missing ## Approved or its content"):
					self.verify("release")
		path.write_text(original.replace("## Approved\n\nA.", "~~~~\n## Approved\n\nA.\n~~~~"))
		with self.assertRaisesRegex(VERIFIER.SourcePolicyError, "missing ## Approved"):
			self.verify("release")

	def test_releasing_core_requires_the_audit_from_its_source_tree(self):
		self.write_workspace("release")
		with self.assertRaisesRegex(VERIFIER.SourcePolicyError, "retained core checkout"):
			self.verify("release", claims_audit=self.workspace / "external.md")

	def test_store_kit_in_release_preflight(self):
		self.write_workspace("release")
		kit = self.workspace / "revetsec/store-conformance"
		with mock.patch.object(VERIFIER, "require_git_state", return_value="a" * 40):
			def preflight():
				return VERIFIER.verify_source_set(self.workspace, "1.1.0", "release")

			self.assertTrue(preflight()["sourceSetCoherent"])
			for relative, before, after in (
				("pom.xml", "<tag>v1.1.0</tag>", "<tag>HEAD</tag>"),
				("pom.xml", "<version>1.1.0</version>", "<version>1.0.0</version>"),
				("pom.xml", "<revetsec.version>${project.version}", "<revetsec.version>1.0.0"),
				("consumer/pom.xml", "<version>1.1.0</version>", "<version>1.0.0</version>"),
				("consumer/pom.xml", "<version>${project.version}", "<version>1.0.0"),
				("README.md", "<version>1.1.0</version>", "<version>1.0.0</version>"),
				("README.md", "<scope>test</scope>", "<scope>compile</scope>"),
			):
				with self.subTest(relative=relative, before=before):
					path = kit / relative
					original = path.read_text()
					self.assertIn(before, original)
					path.write_text(original.replace(before, after, 1))
					with self.assertRaisesRegex(VERIFIER.SourcePolicyError, "store kit"):
						preflight()
					path.write_text(original)
			(kit / "build.md").write_text("Install com.revetsec:revetsec:1.1.0-SNAPSHOT.\n")
			with self.assertRaisesRegex(VERIFIER.SourcePolicyError, "active release input"):
				preflight()

	def test_release_changelog_still_marked_snapshot_is_rejected(self):
		self.write_workspace("release")
		path = self.workspace / "revetsec-soklet" / "CHANGELOG.md"
		path.write_text(
			path.read_text(encoding="utf-8") + "The version is `1.1.0-SNAPSHOT`.\n",
			encoding="utf-8",
		)
		with self.assertRaises(VERIFIER.SourcePolicyError) as raised:
			self.verify("release")
		self.assertIn("still describes 1.1.0-SNAPSHOT", str(raised.exception))

	def test_active_release_input_still_marked_snapshot_is_rejected(self):
		self.write_workspace("release")
		path = self.workspace / "revetsec-soklet" / "README.md"
		path.write_text("Use com.revetsec:revetsec:1.1.0-SNAPSHOT.\n", encoding="utf-8")
		with self.assertRaises(VERIFIER.SourcePolicyError) as raised:
			self.verify("release")
		self.assertIn("active release input still names 1.1.0-SNAPSHOT", str(raised.exception))

	def test_release_record_template_coordinate_drift_is_rejected(self):
		self.write_workspace("snapshot")
		path = self.workspace / "revetsec" / "release" / "RELEASE_RECORD.template.json"
		template = json.loads(path.read_text(encoding="utf-8"))
		template["components"][0]["coordinates"] = "com.revetsec:revetsec:1.1.1"
		path.write_text(json.dumps(template), encoding="utf-8")
		with self.assertRaises(VERIFIER.SourcePolicyError) as raised:
			self.verify("snapshot")
		self.assertIn("template coordinates", str(raised.exception))

	def test_clean_release_requires_adapter_pins_at_core_head(self):
		self.write_workspace("release")
		path = self.workspace / "revetsec-soklet" / ".github" / "workflows" / "ci.yml"
		path.write_text("env:\n  REVETSEC_CORE_SHA: '" + "b" * 40 + "'\n", encoding="utf-8")
		with self.assertRaises(VERIFIER.SourcePolicyError) as raised:
			self.verify("release", require_clean=True)
		self.assertIn("does not match release core HEAD", str(raised.exception))

	def test_release_record_template_external_dependency_drift_is_rejected(self):
		self.write_workspace("snapshot")
		path = self.workspace / "revetsec" / "release" / "RELEASE_RECORD.template.json"
		template = json.loads(path.read_text(encoding="utf-8"))
		template["externalDependencies"][0]["coordinates"] = "com.soklet:soklet:3.5.1"
		path.write_text(json.dumps(template), encoding="utf-8")
		with self.assertRaises(VERIFIER.SourcePolicyError) as raised:
			self.verify("snapshot")
		self.assertIn("external dependencies differ", str(raised.exception))

	def test_snapshot_phase_cannot_require_release_tag(self):
		self.write_workspace("snapshot")
		with self.assertRaises(VERIFIER.SourcePolicyError) as raised:
			self.verify("snapshot", require_tag=True)
		self.assertIn("valid only in the release phase", str(raised.exception))


if __name__ == "__main__":
	unittest.main()
