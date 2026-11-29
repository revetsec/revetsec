# Copyright 2026 Revetware LLC. Licensed under Apache-2.0.
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from verification.examples.verify_packaged_examples import select_core_revision
from verification.examples.artifact_names import example_jars, project_jar


class ExampleArtifactTests(unittest.TestCase):
    def names(self, properties):
        with tempfile.TemporaryDirectory() as directory:
            pom = Path(directory) / "pom.xml"
            pom.write_text('<project xmlns="http://maven.apache.org/POM/4.0.0"><version>1.0.0</version>'
                           '<artifactId>example</artifactId><properties><soklet.version>4.0.0</soklet.version>'
                           + properties + '</properties></project>')
            self.assertEqual("example-1.0.0.jar", project_jar(pom))
            return example_jars(pom, "playground")

    def test_snapshot_core_and_independently_pinned_adapter(self):
        names = self.names("<revetsec.version>1.1.0-SNAPSHOT</revetsec.version>"
                           "<revetsec.soklet.version>1.0.0</revetsec.soklet.version>")
        self.assertEqual(list(names.values()), ["playground-1.0.0.jar", "revetsec-1.1.0-SNAPSHOT.jar",
                                                "revetsec-soklet-1.0.0.jar", "soklet-4.0.0.jar"])

    def test_earlier_reactors_use_one_version_for_both_dependencies(self):
        names = self.names("<revetsec.version>1.0.0</revetsec.version>")
        self.assertEqual(names["core"], "revetsec-1.0.0.jar")
        self.assertEqual(names["adapter"], "revetsec-soklet-1.0.0.jar")

    def test_requires_literal_versions(self):
        for value in ["../other.jar", "${unresolved}", ""]:
            with self.subTest(version=value), self.assertRaises(ValueError):
                self.names("<revetsec.version>" + value + "</revetsec.version>")

    def test_packaged_examples_record_checkout_head_and_require_matching_core_version(self):
        head = "3" * 40
        with tempfile.TemporaryDirectory() as directory, patch("subprocess.check_output", return_value=head):
            source = Path(directory)
            pom = source / "pom.xml"
            pom.write_text('<project xmlns="http://maven.apache.org/POM/4.0.0"><version>1.1.0</version>'
                           '<artifactId>revetsec</artifactId><properties><soklet.version>4.0.0</soklet.version>'
                           '<revetsec.version>1.1.0</revetsec.version></properties></project>')
            self.assertEqual(select_core_revision(source, None, pom), head)
            self.assertEqual(select_core_revision(source, head, pom), head)
            with self.assertRaisesRegex(ValueError, "exact revision"):
                select_core_revision(source, "4" * 40, pom)
            pom.write_text(pom.read_text().replace("<version>1.1.0", "<version>1.0.0"))
            with self.assertRaisesRegex(ValueError, "version must match"):
                select_core_revision(source, None, pom)
