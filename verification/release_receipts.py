# Copyright 2026 Revetware LLC. Licensed under Apache-2.0.
"""Publish complete JSON receipts without overwriting an existing directory entry."""

import json
import os
import tempfile


def publish_receipt(path, result, error):
	if not path.parent.is_dir():
		raise error(f"receipt parent directory does not exist: {path.parent}")
	temporary = tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False)
	try:
		with temporary as stream:
			json.dump(result, stream, indent=2, sort_keys=True)
			stream.write("\n")
		try:
			os.link(temporary.name, path)
		except FileExistsError as exception:
			raise error(f"receipt path already exists: {path}") from exception
	finally:
		os.unlink(temporary.name)
