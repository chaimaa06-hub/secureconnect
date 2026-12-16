import os

import pytest

from secureconnect import crypto
from secureconnect.tls import provision


@pytest.fixture(scope="session")
def identities():
    return {name: crypto.new_identity() for name in ("alice", "bob", "charlie")}


@pytest.fixture(scope="session")
def relay_host():
    return os.environ.get("SECURECONNECT_TEST_HOST", "127.0.0.1")


@pytest.fixture(scope="session")
def certificates(tmp_path_factory, relay_host):
    directory = tmp_path_factory.mktemp("tls")
    provision(directory, [relay_host])
    return directory
