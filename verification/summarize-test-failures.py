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

"""Summarize Surefire failures using class and method names only."""
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET


def failures(directory):
    for report in sorted(directory.glob("TEST-*.xml")):
        try:
            suite = ET.parse(report).getroot()
        except (OSError, ET.ParseError):
            continue
        for case in suite.iter("testcase"):
            if case.find("failure") is None and case.find("error") is None:
                continue
            # Parameterized test display names can include raw input.
            method = re.match(r"[A-Za-z_$][A-Za-z0-9_$]*", case.get("name", ""))
            owner = case.get("classname", "")
            if method and re.fullmatch(r"[A-Za-z0-9_.$]+", owner):
                yield f"{owner}.{method.group()}"


if __name__ == "__main__":
    names = sorted(set(failures(Path(sys.argv[1]))))
    if names:
        print("### Failed test methods\n")
        for name in names[:20]:
            print(f"- `{name}`")
        if len(names) > 20:
            print(f"\n{len(names) - 20} more in the Surefire reports.")
    else:
        print("Surefire recorded no named failing test. Check the first failing build step.")
