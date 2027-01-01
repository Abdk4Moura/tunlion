"""The VPN gate's reading of the host's pairing code screen.

The transcripts are what `tunlion add --for=device --word ...` printed on a
pseudo-terminal (ANSI removed), recorded from a release build.

    python3 -m unittest discover -s android/acceptance -p 'test_vpn_pair.py'
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vpn_pair import find_code  # noqa: E402

REVIEW = "  Adding one of your own devices. It may send you files.\r\n"


def screen(code):
    return (
        REVIEW
        + f"  using your words: {code}\r\n"
        + "]52;c;Y29kZQ==\r\n"
        + f"      {code.upper()}\r\n"
        + "\r\n"
        + "  On the other device: tunlion join, then enter this code. Keep this window open.\r\n"
        + f"  or open https://tunlion.net/j#{code}\r\n"
        + "  (the QR needs 14 rows and this window has 0; the top would be cut off)\r\n"
        + f"  {code}\r\n"
        + "  It works once, for 10 minutes. The Tunlion app can scan it.\r\n"
    )


class FindCode(unittest.TestCase):
    def test_two_word_code(self):
        # --word "amber otter 4242": a trailing 3-5 digit group is not a word.
        self.assertEqual(find_code(screen("amber-otter-8501")), "amber-otter-8501")

    def test_words_that_end_in_a_short_number(self):
        # --word "amber otter 42": one or two digits stay in the words, so the
        # code has three groups before its nameplate. The gate's word was
        # "amber otter $RANDOM", which is below 100 once in 328 runs.
        self.assertEqual(find_code(screen("amber-otter-42-3914")), "amber-otter-42-3914")

    def test_not_before_the_server_allocated_the_nameplate(self):
        # The echo of the chosen words comes before `pair-create` is answered;
        # the code exists once the code screen is printed.
        self.assertIsNone(find_code(REVIEW + "  using your words: amber-otter-8501\r\n"))

    def test_not_from_a_line_still_arriving(self):
        partial = screen("amber-otter-8501").split("j#amber-otter-85")[0] + "j#amber-otter-85"
        self.assertIsNone(find_code(partial))


if __name__ == "__main__":
    unittest.main()
