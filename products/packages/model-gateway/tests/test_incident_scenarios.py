"""Incidents in which every check was green: an audit that did not finish, samples that the model has seen, a promise that the process does not keep, a backup that fails together with the first model."""
import pytest

from model_gateway import model_routing


def config(*targets):
    return model_routing.Config({"general": [model_routing.Target(id=f"v/m-{i}.1", base_url=u, max_data_level="L2", api_key=k) for i, (u, k) in enumerate(targets)]}, {})


# ---------- MDL-14: the backup fails together with the first model ----------

@pytest.mark.parametrize("targets,want", [
    ((("https://a.example/v1", "vault://a"),), "没有备用模型"),
    ((("https://a.example/v1", "vault://a"), ("https://A.example/v2", "vault://b")), "同一个地址"),
    ((("https://a.example/v1", "vault://a"), ("https://b.example/v1", "vault://a")), "同一把密钥"),
    ((("https://a.example/v1", "vault://a"), ("https://b.example/v1", "vault://b")), None),
    ((("https://a.example/v1", "vault://a"), ("https://a.example/v1", "vault://a"), ("http://10.0.0.5/v1", "")), None)])
def test_mdl14_a_backup_on_the_same_address_or_key_is_reported(targets, want):
    found = model_routing.common_causes(config(*targets))
    assert (want is None and not found) or (len(found) >= 1 and any(want in f for f in found)), found
