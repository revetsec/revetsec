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

"""Only a terminal artifact download failure from rate-limited Central may request a retry."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SHELL = Path(__file__).resolve().parents[1] / ".github/scripts/maven-cache-attempt.sh"
TRANSFER = ("[ERROR] \tCould not transfer artifact org.apache.maven.plugins:maven-enforcer-plugin:pom:3.7.0 "
            "from/to central (https://repo.maven.apache.org/maven2): HTTP Status: 429")


class MavenCacheAttemptTests(unittest.TestCase):
    def attempt(self, diagnostic, status):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            output = temp / "output"
            output.touch()
            sleep = temp / "sleep"
            sleep.write_text('#!/bin/sh\necho waited >> "$RUNNER_TEMP/delays"\n')
            sleep.chmod(0o700)
            step = temp / "step.sh"
            step.write_text('echo "$DIAGNOSTIC" >&2\nexit "$RESULT"\n')
            env = dict(os.environ, RUNNER_TEMP=directory, GITHUB_OUTPUT=str(output),
                       PATH=directory + os.pathsep + os.environ["PATH"],
                       DIAGNOSTIC=diagnostic, RESULT=str(status))
            run = subprocess.run(["bash", str(SHELL), str(step)], env=env,
                                 capture_output=True, text=True, timeout=10)
            self.assertIn(diagnostic, run.stdout)
            delays = temp / "delays"
            waits = delays.read_text().splitlines() if delays.exists() else []
            return run.returncode, output.read_text().splitlines(), waits

    def test_terminal_central_429_requests_one_cache_refresh(self):
        self.assertEqual((0, ["rate_limited=true"], ["waited"]), self.attempt(TRANSFER, 1))

    def test_success_never_requests_a_retry(self):
        self.assertEqual((0, [], []), self.attempt("[WARNING] HTTP Status: 429\n[INFO] BUILD SUCCESS", 0))

    def test_other_failures_preserve_exit_status_without_a_retry(self):
        for diagnostic in (
            "[WARNING] Could not transfer metadata /.meta/prefixes.txt: HTTP Status: 429\n[ERROR] Build failed",
            TRANSFER.replace("429", "404"),
            TRANSFER.replace("429", "401"),
            TRANSFER.replace("repo.maven.apache.org", "mirror.example"),
            "[ERROR] Checksum validation failed",
        ):
            with self.subTest(diagnostic=diagnostic):
                self.assertEqual((7, [], []), self.attempt(diagnostic, 7))
