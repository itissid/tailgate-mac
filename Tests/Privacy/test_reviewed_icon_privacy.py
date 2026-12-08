"""Only the exact generated, inspected ICNS at its reviewed path is exempt."""
import hashlib
import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('tg_icon_scan', ROOT / 'Scripts/check-public.py')
gate = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = gate
spec.loader.exec_module(gate)


class ReviewedIconPrivacyTests(unittest.TestCase):
    def test_exact_file_only(self):
        path = 'Release/Artwork/Tailgate.icns'
        data = (ROOT / path).read_bytes()
        self.assertEqual(data[:4], b'icns')
        self.assertEqual(int.from_bytes(data[4:8], 'big'), len(data))
        self.assertEqual(hashlib.sha256(data).hexdigest(), '12e9e599106bad50c159f4c5cfb4b2959170ad508bf4300b48b5edabba0e6702')
        self.assertTrue(gate.reviewed_artwork(path, data))
        self.assertFalse(gate.reviewed_artwork(path, data[:-1]))
        self.assertFalse(gate.reviewed_artwork(path, data + b'x'))
        self.assertFalse(gate.reviewed_artwork('Other/Tailgate.icns', data))
