import unittest

from southea import check_typosquat


class TyposquatTests(unittest.TestCase):
    def test_popular_names_are_fine(self):
        for n in ("requests", "numpy", "pandas", "scikit-learn", "Pillow", "typing_extensions"):
            self.assertIsNone(check_typosquat(n), n)

    def test_swap_and_typo(self):
        self.assertEqual(check_typosquat("reqeusts")[1], "requests")
        self.assertEqual(check_typosquat("numpyy")[1], "numpy")

    def test_lookalike_is_high(self):
        r = check_typosquat("djang0")
        self.assertEqual((r[0], r[1]), ("high", "django"))

    def test_unrelated_names(self):
        for n in ("my-internal-tool", "pytest-xdist", "acme-utils"):
            self.assertIsNone(check_typosquat(n), n)

    def test_extra_popular(self):
        self.assertEqual(check_typosquat("acme-utlis", ["acme-utils"])[1], "acme-utils")


if __name__ == "__main__":
    unittest.main()
