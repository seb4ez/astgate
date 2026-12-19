import pytest
from src.auth import TokenService


@pytest.fixture
def token_service(monkeypatch) -> TokenService:
    monkeypatch.setattr("src.auth.verify_token", lambda _: True)
    return TokenService()
