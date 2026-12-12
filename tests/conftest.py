import secrets

import pytest

from app import create_app


@pytest.fixture
def app(tmp_path):
    return create_app({
        "TESTING": True,
        "DATABASE": str(tmp_path / "test.db"),
        "SECRET_KEY": "test-secret",
        "MFA_ENC_KEY": secrets.token_hex(32),
        "CSRF_ENABLED": False,
        "RATELIMIT_ENABLED": False,
    })
