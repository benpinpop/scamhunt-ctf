import re

import pytest

from scamhunt.validation.redirects import safe_redirect_target
from scamhunt.validation.usernames import normalize_username, username_problems

# The same pattern is enforced by the DB check constraint; keep them in sync.
DB_USERNAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$"


@pytest.mark.parametrize("name", ["bob", "Alice_99", "j.doe", "x-ray", "a" * 32, "007agent"])
def test_valid_usernames(name):
    assert username_problems(name) == []
    assert re.match(DB_USERNAME_PATTERN, name)


@pytest.mark.parametrize(
    "name",
    ["ab", "a" * 33, "_leading", ".dot", "has space", "semi;colon", "émile", "tab\tname", ""],
)
def test_invalid_usernames(name):
    problems = username_problems(name)
    assert len(problems) == 1, problems
    assert not re.match(DB_USERNAME_PATTERN, name)


@pytest.mark.parametrize("name", ["admin", "Admin", "ROOT", "Support", "scamhunt"])
def test_reserved_usernames(name):
    assert username_problems(name) == ["That username is reserved."]
    assert username_problems(name, allow_reserved=True) == []


def test_normalize_username():
    assert normalize_username("  Alice  ") == "Alice"
    assert normalize_username(None) == ""


@pytest.mark.parametrize("target", ["/", "/dashboard", "/admin/users?page=2", "/a/b#frag"])
def test_safe_redirects_allowed(target):
    assert safe_redirect_target(target) == target


@pytest.mark.parametrize(
    "target",
    [
        None,
        "",
        "https://evil.example/",
        "//evil.example",
        "/\\evil.example",
        "\\\\evil.example",
        "/\t/evil.example",
        "/\n/evil.example",
        "javascript:alert(1)",
        "dashboard",
        "http:/evil.example",
    ],
)
def test_unsafe_redirects_rejected(target):
    assert safe_redirect_target(target) is None
