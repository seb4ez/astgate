import pytest
from src.auth import TokenService


@pytest.fixture
def token_service() -> TokenService:
    return TokenService()
