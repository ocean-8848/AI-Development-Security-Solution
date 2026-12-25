from security_policies import model_review


def test_secrets_are_removed_before_the_llm():
    out = model_review._payload("skill", {"a": "key AKIAIOSFODNN7EXAMPLE and 11010519491231002X"})
    assert "AKIAIOSFODNN7EXAMPLE" not in out and "11010519491231002X" not in out
