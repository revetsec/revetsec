#!/usr/bin/env python3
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

"""Verify a local public release-signing key and create an identity receipt."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from release_receipts import publish_receipt


SCHEMA = "revetsec.release-signing-key-verification.v2"
DEFAULT_PUBLIC_KEY = Path(__file__).resolve().parents[1] / "release" / "release-key.asc"
FINGERPRINT = re.compile(r"(?:[0-9A-F]{40}|[0-9A-F]{64})")
MAX_KEY_BYTES = 1024 * 1024


class SigningKeyPolicyError(ValueError):
	"""The release key is missing, unsafe or has the wrong identity."""


def invoke_gpg(arguments, timeout_seconds, command_runner=None):
	if command_runner is not None:
		output = command_runner(arguments, timeout_seconds)
		if not isinstance(output, str):
			raise SigningKeyPolicyError("test GPG runner returned a non-string")
		return output
	try:
		result = subprocess.run(
			arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
			check=False, timeout=timeout_seconds,
		)
	except (OSError, subprocess.TimeoutExpired) as exception:
		raise SigningKeyPolicyError(f"cannot inspect the release key: {exception}") from exception
	if result.returncode != 0:
		detail = result.stderr.strip() or result.stdout.strip() or "GPG returned no diagnostic"
		raise SigningKeyPolicyError(f"GPG rejected the release key: {detail}")
	return result.stdout


def parse_timestamp(value, label):
	try:
		seconds = int(value)
	except (TypeError, ValueError) as exception:
		raise SigningKeyPolicyError(f"key has an invalid {label} timestamp") from exception
	if seconds < 1:
		raise SigningKeyPolicyError(f"key has an invalid {label} timestamp")
	return seconds


def parse_key_listing(listing, expected_fingerprint, verified_at):
	keys = []
	current = None
	for line in listing.splitlines():
		fields = line.split(":")
		record_type = fields[0] if fields else ""
		if record_type in {"sec", "ssb"}:
			raise SigningKeyPolicyError("key material contains a secret key")
		if record_type in {"pub", "sub"}:
			if len(fields) < 12:
				raise SigningKeyPolicyError("GPG returned a malformed public-key record")
			expires = None if fields[6] == "" else parse_timestamp(fields[6], "expiration")
			current = {
				"type": "primary" if record_type == "pub" else "subkey",
				"fingerprint": None,
				"validity": fields[1],
				"algorithm": fields[3],
				"created": parse_timestamp(fields[5], "creation"),
				"expires": expires,
				"capabilities": fields[11],
			}
			keys.append(current)
		elif record_type == "fpr" and current is not None and current["fingerprint"] is None:
			if len(fields) < 10 or not FINGERPRINT.fullmatch(fields[9]):
				raise SigningKeyPolicyError("GPG returned a malformed key fingerprint")
			current["fingerprint"] = fields[9]

	primary_keys = [key for key in keys if key["type"] == "primary"]
	if len(primary_keys) != 1:
		raise SigningKeyPolicyError("key file must contain exactly one primary public key")
	if any(key["fingerprint"] is None for key in keys):
		raise SigningKeyPolicyError("key listing omitted a key fingerprint")
	primary = primary_keys[0]
	if primary["fingerprint"] != expected_fingerprint:
		raise SigningKeyPolicyError(
			f"primary fingerprint is {primary['fingerprint']}, expected {expected_fingerprint}"
		)
	verified_seconds = int(verified_at.timestamp())
	for key in keys:
		if key["created"] > verified_seconds:
			raise SigningKeyPolicyError(f"{key['type']} was created in the future")
	if (
		primary["validity"] in {"d", "e", "r"}
		or primary["expires"] is not None and primary["expires"] <= verified_seconds
	):
		raise SigningKeyPolicyError("primary key is disabled, expired or revoked")
	signing_keys = [
		key for key in keys
		if "s" in key["capabilities"]
		and key["validity"] not in {"d", "e", "r"}
		and (key["expires"] is None or key["expires"] > verified_seconds)
	]
	if not signing_keys:
		raise SigningKeyPolicyError("key has no usable signing key")
	return primary, signing_keys


def verify_signing_key(
	public_key, expected_fingerprint, gpg="gpg", timeout_seconds=30,
	command_runner=None, now=None,
):
	if not isinstance(expected_fingerprint, str) or not FINGERPRINT.fullmatch(expected_fingerprint):
		raise SigningKeyPolicyError("expected fingerprint must be 40 or 64 uppercase hexadecimal characters")
	verified_at = now or datetime.now(timezone.utc)
	if verified_at.tzinfo is None:
		raise SigningKeyPolicyError("verification time must include a timezone")
	key_file = Path(public_key)
	if not key_file.is_file():
		raise SigningKeyPolicyError(f"public key must be a regular file: {key_file}")
	with key_file.open("rb") as stream:
		key_data = stream.read(MAX_KEY_BYTES + 1)
	if not key_data:
		raise SigningKeyPolicyError("public key is empty")
	if len(key_data) > MAX_KEY_BYTES:
		raise SigningKeyPolicyError("public key exceeds the size limit")
	with tempfile.TemporaryDirectory(prefix="revetsec-release-key-") as temporary:
		home = Path(temporary) / "gnupg"
		home.mkdir(mode=0o700)
		key_path = Path(temporary) / "release-key.asc"
		key_path.write_bytes(key_data)
		base = [str(gpg), "--batch", "--no-options", "--homedir", str(home)]
		version_lines = invoke_gpg([str(gpg), "--version"], timeout_seconds, command_runner).splitlines()
		if not version_lines or not version_lines[0].strip():
			raise SigningKeyPolicyError("GPG did not report its version")
		listing = invoke_gpg(
			base + ["--with-colons", "--import-options", "show-only", "--import", str(key_path)],
			timeout_seconds,
			command_runner,
		)
	primary, signing_keys = parse_key_listing(listing, expected_fingerprint, verified_at)
	def key_receipt(key):
		return {
			"fingerprint": key["fingerprint"],
			"type": key["type"],
			"algorithm": key["algorithm"],
			"created": key["created"],
			"expires": key["expires"],
			"capabilities": key["capabilities"],
		}
	return {
		"schema": SCHEMA,
		"verifiedAt": verified_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
		"publicKey": {
			"sha256": hashlib.sha256(key_data).hexdigest(),
			"sizeBytes": len(key_data),
		},
		"primaryKey": key_receipt(primary),
		"signingKeys": [key_receipt(key) for key in signing_keys],
		"gpgVersion": version_lines[0].strip(),
		"result": "PASS",
	}


def write_receipt(path, result):
	publish_receipt(path, result, SigningKeyPolicyError)


def main(argv=None):
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--public-key", type=Path, default=DEFAULT_PUBLIC_KEY, help="armored public key (default: release/release-key.asc)")
	parser.add_argument("--expect-fingerprint", required=True, help="full uppercase primary fingerprint")
	parser.add_argument("--gpg", default="gpg", help="GPG executable")
	parser.add_argument("--timeout", type=int, default=30, help="GPG timeout in seconds")
	parser.add_argument("--output", type=Path, required=True, help="create-new JSON receipt path")
	arguments = parser.parse_args(argv)
	if arguments.timeout < 1 or arguments.timeout > 300:
		parser.error("--timeout must be between 1 and 300 seconds")
	try:
		result = verify_signing_key(
			arguments.public_key, arguments.expect_fingerprint, gpg=arguments.gpg,
			timeout_seconds=arguments.timeout,
		)
		write_receipt(arguments.output, result)
	except (SigningKeyPolicyError, OSError) as exception:
		print(f"Release signing-key verification failed: {exception}", file=sys.stderr)
		return 1
	print(json.dumps(result, indent=2, sort_keys=True))
	return 0


if __name__ == "__main__":
	sys.exit(main())
