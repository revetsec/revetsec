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

"""Resolve the component versions, adapter minimums and publication set for a release."""

import re


from release_artifacts import CORE
SCHEMA = "revetsec.release-record.v5"


def component_plan(record, repositories, error):
	if record.get("schema") != SCHEMA:
		raise error(f"release record must use {SCHEMA}")
	version = record["version"]
	plan = record.get("releasePlan")
	if not isinstance(plan, dict) or set(plan) != set(repositories):
		raise error("releasePlan must name each release repository exactly once")
	for name, item in plan.items():
		keys = {"version", "publish"} if name == CORE else {"version", "publish", "minimumCoreVersion"}
		if not isinstance(item, dict) or set(item) != keys or type(item["publish"]) is not bool:
			raise error(f"releasePlan entry is invalid for {name}")
		for key in keys - {"publish"}:
			if not isinstance(item[key], str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", item[key]):
				raise error(f"releasePlan {name}.{key} must be a literal X.Y.Z version")
	if not any(item["publish"] and item["version"] == version for item in plan.values()):
		raise error("the record version must identify a component selected for publication")
	for name, item in plan.items():
		if name != CORE:
			check_core_minimum(item["minimumCoreVersion"], plan[CORE]["version"], error)
	return plan


def check_core_minimum(minimum, selected, error):
	minimum_parts = tuple(int(part) for part in minimum.split("."))
	selected_parts = tuple(int(part) for part in selected.split("."))
	if minimum_parts[0] != selected_parts[0] or minimum_parts > selected_parts:
		raise error("the selected core must satisfy the adapter minimum within its supported major")
