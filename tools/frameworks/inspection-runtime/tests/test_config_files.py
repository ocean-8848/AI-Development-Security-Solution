"""The error for a file that cannot be read names the file, whatever kind of error the reader raised."""
import json

import pytest

from inspection_runtime import config_files


class Strange(ValueError):
    def __init__(self, a, b):
        super().__init__(f"{a} {b}")


def test_a_json_file_that_was_cut_off_is_named():
    with pytest.raises(ValueError, match=r"x\.json:2.*JSON"):
        with config_files.naming("x.json"):
            json.loads('{"a": 1,\n"b": [')


def test_an_error_that_cannot_be_made_from_one_text_keeps_its_words():
    with pytest.raises(ValueError, match="x.txt：one two"):
        with config_files.naming("x.txt"):
            raise Strange("one", "two")


def test_a_character_that_cannot_be_written_is_named():
    with pytest.raises(ValueError, match=r"card\.yaml：.*U\+D800"):
        with config_files.naming("card.yaml"):
            "a\ud800".encode()


def test_an_error_that_is_not_made_from_one_text_is_named_too():
    with pytest.raises(ValueError, match=r"card\.json:1:2.*JSON"):
        with config_files.naming("card.json"):
            json.loads("{")
