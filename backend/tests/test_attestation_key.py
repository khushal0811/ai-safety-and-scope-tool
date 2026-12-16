"""Production must not fall back to a random attestation key."""

import pytest

from app.config import settings
from app.engine import attestation


def test_production_without_a_key_refuses_to_sign(monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "ATTESTATION_HMAC_KEY", "")
    with pytest.raises(RuntimeError, match="ATTESTATION_HMAC_KEY"):
        attestation.attestation_key()


def test_production_with_a_key_signs(monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "ATTESTATION_HMAC_KEY", "a-real-secret")
    assert attestation.attestation_key() == b"a-real-secret"


def test_development_still_uses_a_temporary_key(monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "development")
    monkeypatch.setattr(settings, "ATTESTATION_HMAC_KEY", "")
    assert len(attestation.attestation_key()) == 32
