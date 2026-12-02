import copy

import pytest

from ansible_collections.semgrep.policy_as_code.plugins.module_utils import policy_core as core
from fake import FakeSemgrep


@pytest.fixture
def fake():
    return FakeSemgrep()


@pytest.fixture
def client(fake):
    return core.Client(fake, 1)


@pytest.fixture
def doc(client):
    """The platform's own state as a document: applying it changes nothing."""
    return copy.deepcopy(core.export(client)["policy"])
