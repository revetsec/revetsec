# Copyright 2026 Revetware LLC. Licensed under Apache-2.0.
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
from threading import Barrier
import unittest

from release_receipts import publish_receipt


class ReleaseReceiptTests(unittest.TestCase):
	def test_concurrent_publishers_share_one_complete_receipt(self):
		with tempfile.TemporaryDirectory() as directory:
			path = Path(directory) / "receipt.json"
			barrier = Barrier(2)

			def publish(writer):
				barrier.wait()
				try:
					publish_receipt(path, {"writer": writer}, ValueError)
					return writer
				except ValueError as error:
					self.assertIn("already exists", str(error))
					return None

			with ThreadPoolExecutor(max_workers=2) as executor:
				winners = [writer for writer in executor.map(publish, (1, 2)) if writer is not None]
			self.assertEqual(winners, [json.loads(path.read_text())["writer"]])
			self.assertEqual(list(path.parent.iterdir()), [path])

	def test_incomplete_json_and_existing_symlink(self):
		with tempfile.TemporaryDirectory() as directory:
			path = Path(directory) / "receipt.json"
			with self.assertRaises(TypeError):
				publish_receipt(path, {"bad": object()}, ValueError)
			self.assertEqual(list(path.parent.iterdir()), [])
			target = path.parent / "absent"
			path.symlink_to(target)
			with self.assertRaisesRegex(ValueError, "already exists"):
				publish_receipt(path, {}, ValueError)
			self.assertTrue(path.is_symlink())
			self.assertFalse(target.exists())
