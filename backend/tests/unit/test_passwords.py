import pytest

from scamhunt.validation.passwords import MAX_LENGTH, password_problems

GOOD = [
    "Tr1cky-Falcon-Rides",          # 3+ classes, long
    "correct horse battery staple",  # 16+ passphrase, single class allowed
    "mZ7#qLp2!vRx",                 # 12 chars, 4 classes, random
    "Harbor lights 47 at dusk",
    "ScrubJay^Delta^Onion",
]


@pytest.mark.parametrize("pw", GOOD)
def test_strong_passwords_accepted(pw):
    assert password_problems(pw, username="alice") == []


@pytest.mark.parametrize(
    "pw, fragment",
    [
        ("Short7!", "at least 8"),
        ("alllowercaseonly", None),         # 16 chars -> passphrase exemption, but check it's otherwise fine
        ("Password123!", "too common"),
        ("P@ssw0rd2024!!", "too common"),
        ("Welcome2026!!", "too common"),
        ("adminadminADMIN1", "too common"),
        ("MyPassword2026!", "too common"),
        ("Qwerty-Horse-99", "too common"),
        ("Zx!abcdef-Lamp9", "sequences"),
        ("Lamp-12345-Tree", "sequences"),
        ("Lamp-98765-Tree", "sequences"),
        ("Aaaa!aaaa1Bbbb", "repeating"),
        ("ab12AB12ab12AB12", "repeating the same chunk"),
        ("Ab1!Ab1!bA1!", "distinct"),
    ],
)
def test_weak_passwords_rejected(pw, fragment):
    problems = password_problems(pw, username="alice")
    if fragment is None:
        assert problems == []
    else:
        assert any(fragment in p for p in problems), problems


def test_username_inside_password_rejected():
    problems = password_problems("Xy!alice-Horse7", username="Alice")
    assert any("username" in p for p in problems)


def test_leet_username_inside_password_rejected():
    problems = password_problems("Xy!4l1ce-Horse7", username="alice")
    assert any("username" in p for p in problems)


def test_short_username_not_matched():
    # Two-letter fragments are too noisy to reject on.
    assert password_problems("Tr1cky-Falcon-Rides", username="ri") == []


def test_max_length_enforced():
    problems = password_problems("Aa1!" + "x7Qz" * 40)
    assert len("Aa1!" + "x7Qz" * 40) > MAX_LENGTH
    assert any("at most" in p for p in problems)


def test_min_length_is_configurable():
    assert any("at least 20" in p for p in password_problems("Tr1cky-Falcon-Ri", min_length=20))
    assert password_problems("mZ7#qLp2", min_length=8) == []


def test_passwords_do_not_require_character_classes():
    assert password_problems("lowercase", min_length=8) == []


def test_empty_password():
    problems = password_problems("")
    assert any("at least" in p for p in problems)
