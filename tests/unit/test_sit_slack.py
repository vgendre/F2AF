"""
tests/test_sit_slack.py
"""

from f2af.techniques.sit_slack import SIT_SLACK_PER_BLOCK, SITSlack


class TestSITSlack:
    def test_capacity_multiple_of_slack(self, writable_image):
        t = SITSlack(writable_image, seed=0)
        cap = t.capacity()
        assert cap > 0
        assert cap % SIT_SLACK_PER_BLOCK == 0

    def test_write_read_roundtrip(self, writable_image):
        t = SITSlack(writable_image, seed=0)
        payload = b"sit_slack_test_data"
        t.write(payload)
        assert t.read() == payload

    def test_clear(self, writable_image):
        t = SITSlack(writable_image, seed=0)
        t.write(b"test")
        t.clear()
        assert t.read() == b""
