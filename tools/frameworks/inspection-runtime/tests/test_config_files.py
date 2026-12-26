"""An error about a file names the file, whatever kind of error it is."""
import json

import pytest

from inspection_runtime import config_files


def test_a_character_that_cannot_be_written_is_named():
    with pytest.raises(ValueError, match=r"card\.yaml：.*U\+D800"):
        with config_files.naming("card.yaml"):
            "a\ud800".encode()


def test_an_error_that_is_not_made_from_one_text_is_named_too():
    with pytest.raises(ValueError, match=r"card\.json：Expecting"):
        with config_files.naming("card.json"):
            json.loads("{")
