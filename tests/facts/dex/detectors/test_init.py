"""Testes de facts/dex/detectors/__init__.py (build)."""
import unittest

from apk_facts.facts.dex import detectors

from ..fakes import jv


class TestBuild(unittest.TestCase):
    def test_one_instance_of_each_detector(self):
        built = detectors.build({"call_targets": {}}, jv())
        self.assertEqual([type(d) for d in built], list(detectors.DETECTORS))
