# Pattern: upgrading assertion specificity from level 1 to level 3 (after)
from users.directory import lookup_user


def test_lookup_user_email() -> None:
    user = lookup_user("usr_100")
    assert user.id == "usr_100"
    assert user.email == "alice@example.com"
