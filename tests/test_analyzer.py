from __future__ import annotations

from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

from bintriage.analyzer import analyze_file
from bintriage.cli import _analyze_target
from bintriage.external_tools import _load_json_prefix, run_external_analysis


def _minimal_macho64() -> bytes:
    magic = 0xFEEDFACF
    cpu_type = 0x01000007
    cpu_subtype = 3
    file_type = 2
    ncmds = 0
    sizeofcmds = 0
    flags = 0x00200000
    reserved = 0
    return struct.pack("<IiiIIIII", magic, cpu_type, cpu_subtype, file_type, ncmds, sizeofcmds, flags, reserved)


class AnalyzerTests(unittest.TestCase):
    def test_unknown_binary_reports_unsupported_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blob.bin"
            path.write_bytes(b"not-a-real-binary strcpy system")
            report = analyze_file(path)
            self.assertEqual(report.file_type, "unknown")
            self.assertTrue(any(item.title == "Unsupported format" for item in report.findings))
            self.assertTrue(any("strcpy" in item.title for item in report.findings))

    def test_macho_binary_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.macho"
            path.write_bytes(_minimal_macho64())
            report = analyze_file(path)
            self.assertEqual(report.file_type, "Mach-O")
            self.assertEqual(report.architecture, "x86_64")
            self.assertEqual(report.mitigations["PIE"], True)

    def test_recursive_directory_scan_returns_multiple_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.bin").write_bytes(b"plain data")
            nested = root / "nested"
            nested.mkdir()
            (nested / "b.bin").write_bytes(_minimal_macho64())
            cache_dir = root / "__pycache__"
            cache_dir.mkdir()
            (cache_dir / "ignored.pyc").write_bytes(b"cache")
            reports = _analyze_target(root, recursive=True, min_string_length=5, external_tool="none")
            self.assertEqual(len(reports), 2)
            self.assertEqual({report.file_type for report in reports}, {"unknown", "Mach-O"})

    def test_external_auto_without_tools_returns_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blob.bin"
            path.write_bytes(b"plain data")
            with mock.patch("bintriage.external_tools.shutil.which", return_value=None), mock.patch(
                "bintriage.external_tools._find_user_tool_candidates", return_value=[]
            ):
                payload = run_external_analysis(path, external_tool="auto")
            self.assertEqual(payload, {})

    def test_json_prefix_loader_handles_trailing_warnings(self) -> None:
        raw = '{"info":{"arch":"x86","bits":64}}\nWARN: trailing text'
        payload = _load_json_prefix(raw)
        self.assertEqual(payload, {"info": {"arch": "x86", "bits": 64}})


if __name__ == "__main__":
    unittest.main()
