import unittest

import sample_check


class CourseSample(unittest.TestCase):
    def test_supplied_file(self):
        report = sample_check.check()
        self.assertEqual(report["bytes"], 18)
        for mode, size in {"gcm": 85, "cbc": 119, "rsa": 384, "hybrid": 437}.items():
            with self.subTest(mode=mode):
                row = report["roundtrips"][mode]
                self.assertEqual(row["encrypted_bytes"], size)
                self.assertEqual(row["sha256"], report["sha256"])
                self.assertEqual(row["restored_bytes"], report["bytes"])
        self.assertEqual(report["roundtrips"]["cbc"]["changed_mac_exit"], 2)
        self.assertEqual(report["rsa_pss"]["valid_exit"], 0)
        self.assertEqual(report["rsa_pss"]["changed_message_exit"], 2)
        self.assertEqual(report["rsa_pss"]["signature_bytes"], 384)
