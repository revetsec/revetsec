#!/usr/bin/env bash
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

# First attempt only. GitHub passes the workflow's run block as a script.
set -euo pipefail

log=$(mktemp "$RUNNER_TEMP/maven-attempt.XXXXXX")
if bash -eo pipefail "$1" 2>&1 | tee "$log"; then
  exit 0
else
  status=$?
fi

# A warning about Central's prefixes.txt can precede an unrelated build failure.
# Only a failed artifact transfer from Central qualifies for the cache retry.
if ! grep -Eq '^\[ERROR\].*Could not transfer artifact .* from/to central \(https://repo\.maven\.apache\.org/maven2/?\): (HTTP Status: |status code: )429([^0-9]|$)' "$log"; then
  exit "$status"
fi

# The other JDK can finish and save this job's dependency cache while we back off.
echo '::warning::Maven Central returned 429. Waiting two minutes before checking the cache and retrying once.'
sleep 120
echo 'rate_limited=true' >> "$GITHUB_OUTPUT"
