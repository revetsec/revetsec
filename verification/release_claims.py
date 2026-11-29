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

"""Validate the release identity and sections of a security claims audit."""

import re


def check_claims_audit(data, version, error):
	try:
		contents = data.decode("utf-8")
	except UnicodeError as exception:
		raise error("security claims audit must be UTF-8") from exception
	if contents.splitlines()[:1] != [f"# Revetsec {version} security claims audit"]:
		raise error(f"security claims audit does not identify release {version}")
	required = ("## Approved", "## Narrowed", "## Rejected")
	sections = {}
	current = None
	fence = ""
	for line in re.sub(r"<!--.*?(?:-->|\Z)", "", contents, flags=re.DOTALL).splitlines():
		delimiter = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
		if fence:
			if delimiter and delimiter[1].startswith(fence) and not delimiter[2].strip():
				fence = ""
		elif delimiter:
			fence = delimiter[1]
		elif re.match(r"^ {0,3}#{1,2}(?:\s|$)", line):
			current = line.strip()
			if current in required:
				if current in sections:
					raise error(f"security claims audit repeats {current}")
				sections[current] = False
		elif current in sections and line.strip():
			sections[current] = True
	for heading in required:
		if not sections.get(heading):
			raise error(f"security claims audit is missing {heading} or its content")
