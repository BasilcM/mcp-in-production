import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@pytest.fixture(scope="session")
def keys(tmp_path_factory):
    d = tmp_path_factory.mktemp("keys")
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                    "-out", d / "priv.pem"], check=True, capture_output=True)
    subprocess.run(["openssl", "rsa", "-in", d / "priv.pem", "-pubout", "-out", d / "pub.pem"],
                   check=True, capture_output=True)
    return (d / "priv.pem").read_text(), d / "pub.pem"
