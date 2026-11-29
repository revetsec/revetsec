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

"""Cryptographically verify release provenance and CycloneDX attestations."""

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

from release_artifacts import source_repository
from release_receipts import publish_receipt


EVIDENCE_VERIFIER_PATH = Path(__file__).resolve().parent / "verify-release-evidence.py"
SPEC = importlib.util.spec_from_file_location("verify_release_evidence", EVIDENCE_VERIFIER_PATH)
EVIDENCE_VERIFIER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EVIDENCE_VERIFIER)
BUNDLE_VERIFIER = EVIDENCE_VERIFIER.BUNDLE_VERIFIER

SCHEMA = "revetsec.release-attestation-verification.v2"
PROVENANCE_PREDICATE = "https://slsa.dev/provenance/v1"
CYCLONEDX_PREDICATE = "https://cyclonedx.org/bom"
COMMIT = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
GH_VERSION = re.compile(r"gh version ([0-9]+)\.([0-9]+)\.([0-9]+)(?:\s|$)")
MINIMUM_GH_VERSION = (2, 102, 0)
MAX_HOSTED_RECEIPT_BYTES = 1024 * 1024
MAX_GH_OUTPUT_BYTES = 32 * 1024 * 1024


class AttestationPolicyError(ValueError):
	"""The release attestations do not prove the required artifact identities."""


def require_safe_gh_version(value):
	if not isinstance(value, str):
		raise AttestationPolicyError("GitHub CLI did not report a parseable version")
	match = GH_VERSION.match(value.strip())
	if match is None:
		raise AttestationPolicyError("GitHub CLI did not report a parseable version")
	version = tuple(int(part) for part in match.groups())
	if version < MINIMUM_GH_VERSION:
		raise AttestationPolicyError("GitHub CLI 2.102.0 or newer is required")
	return value.strip()


def sha256(data):
	return hashlib.sha256(data).hexdigest()


def read_hosted_receipt(path, expected, commit):
	try:
		if path.is_symlink() or not path.is_file():
			raise AttestationPolicyError("hosted-evidence receipt must be a regular file")
		if path.stat().st_size > MAX_HOSTED_RECEIPT_BYTES:
			raise AttestationPolicyError("hosted-evidence receipt exceeds the size limit")
		data = path.read_bytes()
	except OSError as exception:
		raise AttestationPolicyError(f"cannot read hosted-evidence receipt: {exception}") from exception
	try:
		receipt = json.loads(data.decode("utf-8"))
	except (UnicodeError, json.JSONDecodeError) as exception:
		raise AttestationPolicyError("hosted-evidence receipt is not valid UTF-8 JSON") from exception
	if not isinstance(receipt, dict) or set(receipt) != {
		"schema", "verifiedAt", "coordinates", "evidence", "approvedBundle", "payloads",
		"run", "source", "attestations", "signaturesVerified", "signingFingerprint",
		"exactBundleContent",
	}:
		raise AttestationPolicyError("hosted-evidence receipt has an unexpected shape")
	coordinates = ":".join(expected)
	if receipt["schema"] != "revetsec.release-evidence-join.v2" or receipt["coordinates"] != coordinates:
		raise AttestationPolicyError("hosted-evidence receipt identity differs")
	if receipt["signaturesVerified"] is not True or receipt["exactBundleContent"] is not True:
		raise AttestationPolicyError("hosted evidence is not joined to exact signed content")
	group_id, artifact_id, version = expected
	expected_source = {"ref": f"refs/tags/v{version}", "sha": commit}
	if receipt["source"] != expected_source:
		raise AttestationPolicyError("hosted-evidence source differs from the release tag and commit")
	run = receipt["run"]
	if not isinstance(run, dict) or set(run) != {"id", "attempt", "url"}:
		raise AttestationPolicyError("hosted evidence run has an unexpected shape")
	if any(type(run[key]) is not int or run[key] < 1 for key in ("id", "attempt")):
		raise AttestationPolicyError("hosted evidence run ID or attempt is invalid")
	repository = f"revetsec/{source_repository(artifact_id)}"
	if run["url"] != f"https://github.com/{repository}/actions/runs/{run['id']}":
		raise AttestationPolicyError("hosted evidence run URL differs from its identity")
	try:
		EVIDENCE_VERIFIER.validate_attestation_identities(receipt["attestations"], repository)
	except EVIDENCE_VERIFIER.EvidencePolicyError as exception:
		raise AttestationPolicyError(str(exception)) from exception
	return receipt, data


def extract_payloads(bundle, expected, directory):
	group_id, artifact_id, version = expected
	payload_names = BUNDLE_VERIFIER.expected_files(artifact_id, version)
	prefix = f"{group_id.replace('.', '/')}/{artifact_id}/{version}/"
	try:
		with zipfile.ZipFile(bundle) as archive:
			for name in payload_names:
				(directory / name).write_bytes(archive.read(f"{prefix}{name}"))
	except (OSError, KeyError, zipfile.BadZipFile) as exception:
		raise AttestationPolicyError(f"cannot extract verified bundle payloads: {exception}") from exception
	return payload_names


def invoke(command_runner, arguments, timeout_seconds):
	if command_runner is not None:
		output = command_runner(arguments, timeout_seconds)
		if not isinstance(output, str):
			raise AttestationPolicyError("test command runner returned a non-string")
		return output
	try:
		result = subprocess.run(
			arguments,
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
			check=False,
			timeout=timeout_seconds,
		)
	except (OSError, subprocess.TimeoutExpired) as exception:
		raise AttestationPolicyError(f"cannot run GitHub CLI: {exception}") from exception
	if result.returncode != 0:
		detail = result.stderr.strip() or result.stdout.strip() or "GitHub CLI returned no diagnostic"
		raise AttestationPolicyError(f"GitHub CLI attestation verification failed: {detail}")
	if len(result.stdout.encode("utf-8")) > MAX_GH_OUTPUT_BYTES:
		raise AttestationPolicyError("GitHub CLI output exceeds the size limit")
	return result.stdout


def require_successful_job(gh, repository, run, artifact_id, command_runner, timeout):
	endpoint = f"repos/{repository}/actions/runs/{run['id']}"
	conclusion = invoke(command_runner, [str(gh), "api", "--hostname", "github.com", endpoint,
	                                     "--jq", ".conclusion"], timeout)
	if conclusion.strip() != "success":
		raise AttestationPolicyError("release evidence workflow run did not succeed")
	# A successful sibling in an earlier matrix attempt is retained by "Re-run failed jobs".
	job_name = f"Build and attest {artifact_id}" if repository == "revetsec/revetsec" else "Build and attest release payloads"
	jobs = invoke(command_runner, [str(gh), "api", "--hostname", "github.com",
	                               f"{endpoint}/attempts/{run['attempt']}/jobs", "--paginate", "--slurp"], timeout)
	try:
		pages = json.loads(jobs)
	except json.JSONDecodeError as invalid:
		raise AttestationPolicyError("GitHub CLI returned invalid job records") from invalid
	if not isinstance(pages, list) or not all(
		isinstance(page, dict) and isinstance(page.get("jobs"), list) and all(isinstance(job, dict) for job in page["jobs"])
		for page in pages
	):
		raise AttestationPolicyError("GitHub CLI returned invalid job records")
	matches = [job for page in pages for job in page["jobs"] if job.get("name") == job_name]
	if len(matches) != 1 or matches[0].get("status") != "completed" or matches[0].get("conclusion") != "success":
		raise AttestationPolicyError("artifact-producing job did not succeed uniquely in the recorded attempt")


def download_attestation_bundles(gh, repository, hosted, expected, commit, directory, command_runner, timeout):
	_, artifact_id, version = expected
	run = hosted["run"]
	require_successful_job(gh, repository, run, artifact_id, command_runner, timeout)
	artifact = f"release-evidence-{artifact_id}-{version}-{run['id']}-{run['attempt']}"
	download = directory / "hosted"
	invoke(command_runner, [str(gh), "run", "download", str(run["id"]), "--repo", f"github.com/{repository}",
	                        "--name", artifact, "--dir", str(download)], timeout)
	files = EVIDENCE_VERIFIER.read_evidence(download, artifact_id, version)
	manifest = EVIDENCE_VERIFIER.verify_attestation_manifest(files, expected, commit)
	for field in ("run", "source", "attestations"):
		if manifest[field] != hosted[field]:
			raise AttestationPolicyError(f"downloaded workflow {field} differs from the hosted receipt")
	return download


def parse_verified_attestation(output, predicate_type, artifact_name, artifact_sha256, run_invocation):
	try:
		results = json.loads(output)
	except json.JSONDecodeError as exception:
		raise AttestationPolicyError("GitHub CLI returned invalid verification JSON") from exception
	if not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict):
		raise AttestationPolicyError("GitHub CLI must return exactly one verified attestation for the named bundle")
	verification = results[0].get("verificationResult")
	if not isinstance(verification, dict):
		raise AttestationPolicyError("GitHub CLI returned no verification result")
	signature = verification.get("signature")
	certificate = signature.get("certificate") if isinstance(signature, dict) else None
	if not isinstance(certificate, dict) or certificate.get("runInvocationURI") != run_invocation:
		raise AttestationPolicyError("attestation signing certificate identifies a different run or attempt")
	statement = verification.get("statement")
	if not isinstance(statement, dict) or statement.get("predicateType") != predicate_type:
		raise AttestationPolicyError(f"named attestation has the wrong predicate type for {artifact_name}")
	allowed_names = (artifact_name, f"release-evidence/{artifact_name}")
	subjects = statement.get("subject")
	if not isinstance(subjects, list) or not any(
		isinstance(subject, dict) and subject.get("name") in allowed_names
		and isinstance(subject.get("digest"), dict) and subject["digest"].get("sha256") == artifact_sha256
		for subject in subjects
	):
		raise AttestationPolicyError(f"named attestation has no matching subject for {artifact_name}")
	timestamps = verification.get("verifiedTimestamps")
	if not isinstance(timestamps, list) or not timestamps:
		raise AttestationPolicyError(f"named attestation has no verified timestamp for {artifact_name}")
	return statement, len(timestamps)


def gh_verify_arguments(gh, artifact, repository, signer_workflow, source_ref, commit, predicate, signed_bundle):
	return [
		str(gh), "attestation", "verify", str(artifact),
		"--repo", repository,
		"--signer-workflow", signer_workflow,
		"--source-ref", source_ref,
		"--source-digest", commit,
		"--cert-oidc-issuer", "https://token.actions.githubusercontent.com",
		"--deny-self-hosted-runners",
		"--predicate-type", predicate,
		"--bundle", str(signed_bundle),
		"--hostname", "github.com",
		"--format", "json",
	]


def verify_attestations(
	bundle,
	hosted_evidence,
	expected,
	commit,
	gh="gh",
	keyring=None,
	expected_fingerprint=None,
	timeout_seconds=120,
	skip_signature_verification=False,
	command_runner=None,
):
	if not isinstance(commit, str) or not COMMIT.fullmatch(commit):
		raise AttestationPolicyError("commit must be a full lowercase SHA")
	bundle_result = BUNDLE_VERIFIER.verify_bundle(
		bundle,
		expected,
		keyring=keyring,
		expected_fingerprint=expected_fingerprint,
		skip_signature_verification=skip_signature_verification,
	)
	hosted, hosted_data = read_hosted_receipt(hosted_evidence, expected, commit)
	if not isinstance(hosted["approvedBundle"], dict) or hosted["approvedBundle"].get("sha256") != bundle_result["sha256"]:
		raise AttestationPolicyError("hosted evidence used a different approved bundle")
	if hosted["payloads"] != bundle_result["payloads"]:
		raise AttestationPolicyError("hosted evidence payloads differ from the approved bundle")
	if hosted["signingFingerprint"] != bundle_result["signingFingerprint"]:
		raise AttestationPolicyError("hosted evidence used a different release-signing key")
	group_id, artifact_id, version = expected
	repository = f"revetsec/{source_repository(artifact_id)}"
	signer_workflow = f"{repository}/.github/workflows/release-evidence.yml"
	source_ref = f"refs/tags/v{version}"
	gh_version = invoke(command_runner, [str(gh), "--version"], timeout_seconds).splitlines()
	if not gh_version or not gh_version[0].strip():
		raise AttestationPolicyError("GitHub CLI did not report its version")
	gh_identity = require_safe_gh_version(gh_version[0])

	with tempfile.TemporaryDirectory(prefix="revetsec-release-attestations-") as temporary:
		directory = Path(temporary)
		download = download_attestation_bundles(
			gh, repository, hosted, expected, commit, directory, command_runner, timeout_seconds
		)
		run = hosted["run"]
		run_invocation = f"{run['url']}/attempts/{run['attempt']}"
		payload_names = extract_payloads(bundle, expected, directory)
		provenance_subjects = {}
		for name in payload_names:
			path = directory / name
			digest = sha256(path.read_bytes())
			output = invoke(
				command_runner,
				gh_verify_arguments(
					gh, path, repository, signer_workflow, source_ref, commit, PROVENANCE_PREDICATE,
					download / "provenance.sigstore.json",
				),
				timeout_seconds,
			)
			_, timestamp_count = parse_verified_attestation(output, PROVENANCE_PREDICATE, name, digest, run_invocation)
			provenance_subjects[name] = {
				"sha256": digest,
				"verifiedAttestations": 1,
				"verifiedTimestamps": timestamp_count,
			}

		jar_name = f"{artifact_id}-{version}.jar"
		sbom_name = f"{artifact_id}-{version}-cyclonedx.json"
		jar_path = directory / jar_name
		sbom_path = directory / sbom_name
		sbom_digest = sha256(sbom_path.read_bytes())
		try:
			expected_sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
		except (UnicodeError, json.JSONDecodeError) as exception:
			raise AttestationPolicyError("verified bundle SBOM is not valid JSON") from exception
		output = invoke(
			command_runner,
			gh_verify_arguments(
				gh, jar_path, repository, signer_workflow, source_ref, commit, CYCLONEDX_PREDICATE,
				download / "sbom.sigstore.json",
			),
			timeout_seconds,
		)
		statement, sbom_timestamp_count = parse_verified_attestation(
			output, CYCLONEDX_PREDICATE, jar_name, sha256(jar_path.read_bytes()), run_invocation
		)
		if statement.get("predicate") != expected_sbom:
			raise AttestationPolicyError("verified CycloneDX predicate differs from the exact release SBOM")

	return {
		"schema": SCHEMA,
		"verifiedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
		"coordinates": f"{group_id}:{artifact_id}:{version}",
		"repository": repository,
		"source": {"ref": source_ref, "sha": commit},
		"signerWorkflow": signer_workflow,
		"runInvocationURI": run_invocation,
		"githubCli": gh_identity,
		"approvedBundle": {
			"path": str(bundle),
			"sha256": bundle_result["sha256"],
			"signaturesVerified": bundle_result["signaturesVerified"],
			"signingFingerprint": bundle_result["signingFingerprint"],
		},
		"hostedEvidence": {"path": str(hosted_evidence), "sha256": sha256(hosted_data)},
		"attestations": hosted["attestations"],
		"provenance": {
			"predicateType": PROVENANCE_PREDICATE,
			"subjects": provenance_subjects,
			"allSubjectsVerified": True,
		},
		"sbom": {
			"predicateType": CYCLONEDX_PREDICATE,
			"subject": {"name": jar_name, "sha256": bundle_result["payloads"][jar_name]},
			"sbomSha256": sbom_digest,
			"predicateMatchesSbom": True,
			"verifiedAttestations": 1,
			"verifiedTimestamps": sbom_timestamp_count,
		},
		"result": "PASS",
	}


def write_receipt(path, result):
	publish_receipt(path, result, AttestationPolicyError)


def main(argv=None):
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--bundle", required=True, type=Path, help="approved signed Central bundle")
	parser.add_argument("--hosted-evidence", required=True, type=Path, help="hosted-evidence join receipt")
	parser.add_argument(
		"--expect", required=True, type=BUNDLE_VERIFIER.parse_coordinates,
		metavar="GROUP:ARTIFACT:VERSION",
	)
	parser.add_argument("--commit", required=True, help="full release commit")
	parser.add_argument("--keyring", type=Path, help="trusted OpenPGP keyring for gpgv")
	parser.add_argument(
		"--expect-fingerprint",
		help="full uppercase fingerprint of the trusted primary release-signing key",
	)
	parser.add_argument("--gh", default="gh", help="GitHub CLI executable")
	parser.add_argument("--timeout", type=int, default=120, help="per-command timeout in seconds")
	parser.add_argument("--output", required=True, type=Path, help="create-new attestation receipt")
	parser.add_argument(
		"--skip-signature-verification", action="store_true",
		help="accept an unsigned test bundle; intended only for verifier self-tests",
	)
	arguments = parser.parse_args(argv)
	if arguments.timeout < 1 or arguments.timeout > 600:
		parser.error("--timeout must be between 1 and 600 seconds")
	try:
		result = verify_attestations(
			arguments.bundle,
			arguments.hosted_evidence,
			arguments.expect,
			arguments.commit,
			gh=arguments.gh,
			keyring=arguments.keyring,
			expected_fingerprint=arguments.expect_fingerprint,
			timeout_seconds=arguments.timeout,
			skip_signature_verification=arguments.skip_signature_verification,
		)
		write_receipt(arguments.output, result)
	except (BUNDLE_VERIFIER.BundlePolicyError, EVIDENCE_VERIFIER.EvidencePolicyError, AttestationPolicyError, OSError) as exception:
		print(f"Release attestation verification failed: {exception}", file=sys.stderr)
		return 1
	print(json.dumps(result, indent=2, sort_keys=True))
	return 0


if __name__ == "__main__":
	sys.exit(main())
