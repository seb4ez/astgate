# Pattern: updating expected status code and error body keeping level-3 equality (after)
from api.routes import handle_delete_account


def test_delete_account_without_mfa() -> None:
    response = handle_delete_account(user_id="usr_9", mfa_verified=False)
    assert response.status_code == 403
    assert response.body == {"error": "mfa_required"}
