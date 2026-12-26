"""Red-blue round 6: what only one reading of a text shows is still removed."""
from content_protection import data_classification


def test_classify_uses_both_readings():
    """One number is only visible in the raw text, the other only after invisible characters are removed."""
    r = data_classification.classify("7\u200b13800138000 and 139\u200b0013\u200b9000")
    assert "13800138000" not in r.clean and "13900139000" not in data_classification.normalise(r.clean) and r.level == "L3"
