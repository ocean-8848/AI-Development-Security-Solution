"""What the tests of several files start with."""
import pytest

from security_policies import tool_call_intent
from tool_testing.places import TOOLS

ROOT = TOOLS


@pytest.fixture
def norms():
    return tool_call_intent.Norms.load(ROOT / "examples/norms.yaml")
