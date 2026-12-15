# Pattern: upgrading assertion specificity from level 1 to level 3 (before)
from users.directory import lookup_user


def test_lookup_user_email() -> None:
    user = lookup_user("usr_100")
    assert user is not None
    assert user.email
