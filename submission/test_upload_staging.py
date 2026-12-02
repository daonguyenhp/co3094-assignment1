"""Bounded HTTP upload staging and integrity checks."""

import base64
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "CO3094_streaprous"))

from apps.upload_staging import UploadError, UploadStager  # noqa: E402


class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class UploadStagerTests(unittest.TestCase):
    def test_binary_chunks_reassemble_and_verify_hash_before_send(self):
        with tempfile.TemporaryDirectory() as temp:
            stager = UploadStager(
                Path(temp) / "staging", chunk_bytes=4, max_file_size=32
            )
            self.addCleanup(stager.close)
            data = bytes([0, 255, 1, 254, 2, 253, 3, 252, 4])
            started = stager.start(
                "binary.bin", len(data), hashlib.sha256(data).hexdigest()
            )
            chunks = [data[0:4], data[4:8], data[8:9]]
            for seq in (2, 0, 1):
                result = stager.put_chunk(
                    started["upload_id"],
                    seq,
                    base64.b64encode(chunks[seq]).decode("ascii"),
                )
                self.assertFalse(result["duplicate"])
            duplicate = stager.put_chunk(
                started["upload_id"],
                1,
                base64.b64encode(chunks[1]).decode("ascii"),
            )
            self.assertTrue(duplicate["duplicate"])
            completed = stager.complete(started["upload_id"])
            path = Path(completed["path"])
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(completed["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(stager.get_completed(started["upload_id"])["name"], "binary.bin")
            stager.release(started["upload_id"])
            self.assertFalse(path.exists())

    def test_conflicting_duplicate_and_wrong_hash_are_rejected_and_removed(self):
        with tempfile.TemporaryDirectory() as temp:
            stager = UploadStager(Path(temp), chunk_bytes=4, max_file_size=32)
            started = stager.start("a.bin", 4, "0" * 64)
            encoded = base64.b64encode(b"data").decode("ascii")
            stager.put_chunk(started["upload_id"], 0, encoded)
            with self.assertRaisesRegex(UploadError, "conflicting_duplicate"):
                stager.put_chunk(
                    started["upload_id"],
                    0,
                    base64.b64encode(b"else").decode("ascii"),
                )
            with self.assertRaisesRegex(UploadError, "upload_integrity_error"):
                stager.complete(started["upload_id"])
            self.assertFalse(list(Path(temp).glob("*.part")))

    def test_incomplete_invalid_and_traversal_uploads_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            stager = UploadStager(Path(temp), chunk_bytes=4, max_file_size=8)
            with self.assertRaises(UploadError):
                stager.start("../escape", 1, None)
            with self.assertRaisesRegex(UploadError, "invalid_upload_metadata"):
                stager.start("too-large.bin", 9, None)
            started = stager.start("small.bin", 5, None)
            with self.assertRaisesRegex(UploadError, "invalid_chunk"):
                stager.put_chunk(started["upload_id"], 0, "not base64!")
            with self.assertRaisesRegex(UploadError, "upload_incomplete"):
                stager.complete(started["upload_id"])
            stager.release(started["upload_id"])
            self.assertFalse(list(Path(temp).glob("*.part")))

    def test_empty_file_and_expiry(self):
        with tempfile.TemporaryDirectory() as temp:
            clock = FakeClock()
            stager = UploadStager(
                Path(temp), chunk_bytes=4, max_file_size=8, ttl_seconds=5, clock=clock
            )
            empty = stager.start("empty.bin", 0, hashlib.sha256(b"").hexdigest())
            result = stager.complete(empty["upload_id"])
            self.assertEqual(Path(result["path"]).read_bytes(), b"")

            expired = stager.start("expire.bin", 4, None)
            clock.now += 6
            with self.assertRaisesRegex(UploadError, "upload_not_found"):
                stager.get_completed(expired["upload_id"])
            self.assertFalse((Path(temp) / (expired["upload_id"] + ".part")).exists())
            stager.close()


if __name__ == "__main__":
    unittest.main()
