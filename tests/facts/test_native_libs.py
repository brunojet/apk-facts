import unittest

from apk_facts.facts import native_libs


class TestNativeLibs(unittest.TestCase):
    def test_jni_exports(self):
        self.assertEqual(native_libs.jni_exports(["z", "Java_a_B_c", "JNI_OnLoad", "JNI_Other", "JNI_OnUnload"]),
                         ["JNI_OnLoad", "JNI_OnUnload", "Java_a_B_c"])
