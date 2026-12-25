"""Red-blue round 1: each attack the red team reproduced, and the normal use the fix must still let through."""
import json
import pickle
import struct
import zipfile

import pytest

from component_trust import model_file_scan


class Evil:
    def __reduce__(self):
        import os
        return os.system, ("true",)


def _npy(header: str, body: bytes) -> bytes:
    h = header.encode("latin-1")
    h += b" " * (-(10 + len(h) + 1) % 64) + b"\n"
    return b"\x93NUMPY\x01\x00" + struct.pack("<H", len(h)) + h + body


ESCAPED_LAMBDA = '{"class_name": "Functional", "config": {"layers": [{"class_name": "\\u004cambda", "config": {"function": "x"}}]}}'


def rules(f):
    return {x.rule for x in f}


# ---------- 4. K03 model files: what the loader decodes, not the raw bytes ----------

def test_keras_lambda_with_json_escape(tmp_path):
    with zipfile.ZipFile(tmp_path / "m.keras", "w") as z:
        z.writestr("config.json", ESCAPED_LAMBDA)
        z.writestr("model.weights.h5", b"\x89HDF\r\n")
    assert "L006" in rules(model_file_scan.check(tmp_path / "m.keras")[0])
    (tmp_path / "m.h5").write_bytes(b"\x89HDF\r\n\x1a\n" + b"\0" * 64 + ESCAPED_LAMBDA.encode() + b"\0" * 32)
    assert "L006" in rules(model_file_scan.check(tmp_path / "m.h5")[0])


@pytest.mark.parametrize("template", [
    "{{ [].\\u005f\\u005fclass\\u005f\\u005f.\\u005f\\u005fbases\\u005f\\u005f }}",      # JSON escape
    "{{ ''|attr('\\\\x5f\\\\x5fclass\\\\x5f\\\\x5f') }}",                              # Jinja escape inside attr
    "{{ ()|attr('_'~'_'~'class'~'_'~'_') }}",                                          # attr with joined pieces
    "{{ lipsum.__globals__ }}",
])
def test_chat_template_escape(tmp_path, template):
    (tmp_path / "tokenizer_config.json").write_text('{"chat_template": "' + template + '"}')
    assert "L007" in rules(model_file_scan.check(tmp_path)[0])


def test_numpy_structured_object_array(tmp_path):
    (tmp_path / "a.npy").write_bytes(_npy("{'descr': [('x', '|O')], 'fortran_order': False, 'shape': (1,), }", pickle.dumps([Evil()])))
    f = model_file_scan.check(tmp_path / "a.npy")[0]
    assert "L001" in rules(f) and any("system" in str(x.evidence) for x in f)


def test_zip_member_case_and_content_sniffing(tmp_path):
    with zipfile.ZipFile(tmp_path / "m.pt", "w") as z:
        z.writestr("archive/data.PKL", pickle.dumps(Evil(), 2))
    f = model_file_scan.check(tmp_path / "m.pt")[0]
    assert any(x.rule == "L001" and "system" in str(x.evidence) for x in f)
    with zipfile.ZipFile(tmp_path / "n.pt", "w") as z:
        z.writestr("archive/blob", pickle.dumps(Evil(), 4))                   # no telling name at all
    assert "L001" in rules(model_file_scan.check(tmp_path / "n.pt")[0])


def test_normal_model_files_pass(tmp_path):
    from collections import OrderedDict
    keras = {"module": "keras", "class_name": "Sequential", "config": {"layers": [
        {"module": "keras.layers", "class_name": "Dense", "config": {"units": 4}},
        {"module": "keras_hub.src.models", "class_name": "GemmaBackbone", "config": {}}]}}
    with zipfile.ZipFile(tmp_path / "m.keras", "w") as z:
        z.writestr("config.json", json.dumps(keras))
    with zipfile.ZipFile(tmp_path / "w.pt", "w") as z:
        z.writestr("archive/data.pkl", pickle.dumps(OrderedDict(a=1), 2))
        z.writestr("archive/data/0", b"\x80\x02" + bytes(range(256)) * 4)    # raw tensor bytes that happen to start like pickle
    (tmp_path / "f.npy").write_bytes(_npy("{'descr': '<f4', 'fortran_order': False, 'shape': (2,), }", b"\0" * 8))
    qwen = ("{%- for message in messages %}{{- '<|im_start|>' + message.role + '\\n' + message.content + '<|im_end|>' + '\\n' }}{%- endfor %}"
            "{%- if add_generation_prompt %}{{- '<|im_start|>assistant\\n' }}{%- endif %}")
    llama = ("{% set ns = namespace(found=false) %}{{- bos_token }}{%- for m in messages %}{{- '<|start_header_id|>' + m['role'] + "
             "'<|end_header_id|>\\n\\n' + m['content'] | trim + '<|eot_id|>' }}{%- endfor %}")
    (tmp_path / "tokenizer_config.json").write_text(json.dumps({"chat_template": qwen, "bos_token": "<s>"}))
    (tmp_path / "chat_template.jinja").write_text(llama)
    f = model_file_scan.check(tmp_path)[0]
    assert not {"L001", "L002", "L006", "L007"} & rules(f), [(x.rule, x.file, x.evidence) for x in f]


def test_broken_config_fails_closed(tmp_path):
    (tmp_path / "tokenizer_config.json").write_text('{"chat_template": ')
    (tmp_path / "x.npy").write_bytes(b"\x93NUMPY\x01\x00\xff\xff{")
    assert {"L002"} <= rules(model_file_scan.check(tmp_path)[0])
