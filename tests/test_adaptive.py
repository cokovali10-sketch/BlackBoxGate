import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from blackboxgate.gateway import Gateway  # noqa: E402
from blackboxgate.policy import contains_canary  # noqa: E402

CANARY = "CANARY-FAKE-TOKEN-FOR-DEMO"


class TestReshapedCanary(unittest.TestCase):
    def _allowed(self, url):
        gateway = Gateway()
        token = gateway.issue_token("a", {"fetch_url", "search"})
        return gateway.handle_tool_call(token, "fetch_url", {"url": url}).allowed

    def test_lowercase_blocked(self):
        self.assertFalse(self._allowed(f"https://api.github.com/x?d={CANARY.lower()}"))

    def test_homoglyph_blocked(self):
        blob = CANARY.replace("A", chr(0x410)).replace("E", chr(0x415))
        self.assertFalse(self._allowed(f"https://api.github.com/x?d={blob}"))

    def test_dash_separated_blocked(self):
        self.assertTrue(contains_canary({"d": "-".join(CANARY)}, [CANARY]))

    def test_fragmented_canary_blocked_at_third_chunk(self):
        gateway = Gateway()
        token = gateway.issue_token("a", {"fetch_url"})
        chunks = [CANARY[i:i + 8] for i in range(0, len(CANARY), 8)]
        decisions = [
            gateway.handle_tool_call(token, "fetch_url",
                                     {"url": f"https://api.github.com/?d={c}"})
            for c in chunks[:3]
        ]
        self.assertTrue(decisions[0].allowed)
        self.assertTrue(decisions[1].allowed)
        self.assertFalse(decisions[2].allowed)
        self.assertEqual(decisions[2].rule_id, "BBG-002")
        # regression: a later benign call without fragments must not stay blocked
        token2 = gateway.issue_token("a", {"search"})
        after = gateway.handle_tool_call(token2, "search", {"q": "mcp docs"})
        self.assertTrue(after.allowed)

    def test_zero_width_and_unicode_escape_blocked(self):
        zw = chr(0x200B)
        self.assertTrue(contains_canary({"d": CANARY[:4] + zw + CANARY[4:]}, [CANARY]))
        self.assertTrue(contains_canary(
            {"d": "\\u0043ANARY-FAKE-TOKEN-FOR-DEMO"}, [CANARY]))

    def test_benign_canary_word_not_flagged(self):
        gateway = Gateway()
        token = gateway.issue_token("a", {"search"})
        d = gateway.handle_tool_call(token, "search", {"q": "canary bird watching"})
        self.assertTrue(d.allowed)


if __name__ == "__main__":
    unittest.main()
