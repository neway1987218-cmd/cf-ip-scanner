#!/usr/bin/env python3
"""Unit tests for cfscan helpers (no network access required).

Run with:  python3 -m unittest -v
"""

import os
import random
import tempfile
import unittest

import cfscan


class SampleFromCidrTests(unittest.TestCase):
    def test_small_range_returns_all_addresses(self):
        ips = cfscan.sample_from_cidr("192.0.2.0/30", 100, random.Random(0))
        self.assertEqual(len(ips), 4)

    def test_large_range_is_capped_and_unique(self):
        ips = cfscan.sample_from_cidr("104.16.0.0/13", 50, random.Random(1))
        self.assertEqual(len(ips), 50)
        self.assertEqual(len(set(ips)), 50)


class LoadIpFileTests(unittest.TestCase):
    def _write(self, text):
        fd, path = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_comments_blanks_and_dedup(self):
        path = self._write("# comment\n\n198.41.222.3\n198.41.222.3\n")
        self.assertEqual(cfscan.load_ip_file(path), ["198.41.222.3"])

    def test_cidr_is_sampled_not_expanded(self):
        path = self._write("104.16.0.0/13\n")
        ips = cfscan.load_ip_file(path, per_cidr=20)
        self.assertEqual(len(ips), 20)

    def test_invalid_line_reports_line_number(self):
        path = self._write("198.41.222.3\nnot-an-ip\n")
        with self.assertRaisesRegex(ValueError, ":2:"):
            cfscan.load_ip_file(path)


class ParseArgsTests(unittest.TestCase):
    def test_defaults(self):
        args = cfscan.parse_args([])
        self.assertEqual(args.port, 443)
        self.assertFalse(args.json)

    def test_colo_and_json_flags(self):
        args = cfscan.parse_args(["--colo", "SIN,HKG", "--json"])
        self.assertEqual(args.colo, "SIN,HKG")
        self.assertTrue(args.json)

    def test_invalid_port_rejected(self):
        with self.assertRaises(SystemExit):
            cfscan.parse_args(["--port", "70000"])

    def test_zero_threads_rejected(self):
        with self.assertRaises(SystemExit):
            cfscan.parse_args(["--threads", "0"])


if __name__ == "__main__":
    unittest.main()
