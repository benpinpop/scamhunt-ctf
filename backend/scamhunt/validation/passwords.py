"""Password strength policy (server-side, authoritative).

Follows the spirit of NIST SP 800-63B: length first, reject predictable
passwords, and allow long passphrases without composition rules.

Rules
  1. At least ``min_length`` (default 12) and at most 128 characters.
  2. At least 3 of 4 character classes (lower, upper, digit, symbol) —
     OR a passphrase of 16+ characters, which is exempt.
  3. Must not contain the username.
  4. Must not be a common password pattern: a common base word with
     digits/symbols bolted on ("Password123!", "Welcome2026!"), leetspeak
     variants ("P@ssw0rd"), repeats ("adminadmin"), or containing a
     well-known weak token ("password", "qwerty", ...).
  5. No keyboard/alphabet runs of 5+ ("abcde", "12345", "qwert").
  6. No character repeated 4+ times in a row, no whole-password repetition of
     one chunk ("ab12AB12ab12AB12"), and at least 6 distinct characters.
"""
from __future__ import annotations

import re

MAX_LENGTH = 128
PASSPHRASE_LENGTH = 16
SEQUENCE_RUN = 5

# Base words that dominate breach corpora once digits/symbols are stripped,
# plus words specific to this platform.
COMMON_BASE_WORDS = frozenset({
    "password", "passwords", "pass", "qwerty", "qwertyuiop", "qwertz", "azerty", "asdf", "asdfgh",
    "asdfghjkl", "zxcvbn", "zxcvbnm", "qazwsx", "letmein", "welcome", "admin", "administrator",
    "root", "login", "guest", "test", "testing", "default", "changeme", "secret", "hello",
    "iloveyou", "love", "lovely", "monkey", "dragon", "master", "sunshine", "princess", "football",
    "baseball", "soccer", "hockey", "basketball", "superman", "batman", "spiderman", "trustno",
    "shadow", "michael", "jennifer", "jordan", "hunter", "ranger", "buster", "thomas", "robert",
    "harley", "charlie", "andrew", "daniel", "jessica", "pepper", "ginger", "summer", "winter",
    "spring", "autumn", "starwars", "whatever", "freedom", "computer", "internet", "ninja",
    "mustang", "access", "flower", "cookie", "chocolate", "banana", "orange", "apple", "pokemon",
    "minecraft", "fortnite", "google", "facebook", "linkedin", "microsoft", "samsung", "iphone",
    "america", "london", "liverpool", "chelsea", "arsenal", "killer", "matrix", "maverick",
    "merlin", "phoenix", "godzilla", "dolphin", "tigger", "yankees", "cowboys", "eagles",
    "steelers", "lakers", "snoopy", "family", "friends", "forever", "angel", "baby", "babygirl",
    "sweetheart", "abc", "abcd", "abcdef", "bitcoin", "crypto", "ethereum", "blockchain", "wallet",
    "scam", "scammer", "scamhunt", "scamhunter", "scamhuntctf", "ctf", "capturetheflag", "flag",
    "hacker", "hacking", "security", "cyber", "cybersecurity",
})

# Tokens rejected anywhere in the (lowercased, de-leeted) password.
FORBIDDEN_SUBSTRINGS = ("password", "qwerty", "letmein", "changeme", "scamhunt", "iloveyou")

_LEET = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g",
    "@": "a", "$": "s", "!": "i", "|": "i", "+": "t",
})
_SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "01234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")
_REPEAT_RE = re.compile(r"(.)\1{3,}")
_EDGE_NON_LETTERS_RE = re.compile(r"^[^a-z]+|[^a-z]+$")


def _char_class_count(pw: str) -> int:
    return sum((
        any(c.islower() for c in pw),
        any(c.isupper() for c in pw),
        any(c.isdigit() for c in pw),
        any(not c.isalnum() for c in pw),
    ))


def _has_sequence(pw_lower: str) -> bool:
    for seq in _SEQUENCES:
        for s in (seq, seq[::-1]):
            for i in range(len(s) - SEQUENCE_RUN + 1):
                if s[i:i + SEQUENCE_RUN] in pw_lower:
                    return True
    return False


def _is_repeated_chunk(pw: str) -> bool:
    """True if the whole password is one chunk repeated: 'abc123abc123'."""
    n = len(pw)
    return any(n % k == 0 and pw[:k] * (n // k) == pw for k in range(1, n // 2 + 1))


def _core_word(pw: str) -> str:
    """'P@ssw0rd2024!' -> 'password': strip edge digits/symbols, then de-leet."""
    stripped = _EDGE_NON_LETTERS_RE.sub("", pw.lower())
    return stripped.translate(_LEET)


def _is_common(pw: str) -> bool:
    core = _core_word(pw)
    if core in COMMON_BASE_WORDS:
        return True
    # Repetitions of a common word: "adminadmin", "loveloveLove".
    for word in COMMON_BASE_WORDS:
        if len(word) >= 3 and core and core.replace(word, "") == "":
            return True
    deleeted = pw.lower().translate(_LEET)
    return any(tok in deleeted for tok in FORBIDDEN_SUBSTRINGS)


def password_problems(password: str, *, username: str | None = None, min_length: int = 12) -> list[str]:
    """Return a list of human-readable problems; empty means the password is acceptable."""
    pw = password or ""
    problems: list[str] = []

    if len(pw) < min_length:
        problems.append(f"Use at least {min_length} characters.")
    if len(pw) > MAX_LENGTH:
        problems.append(f"Use at most {MAX_LENGTH} characters.")
    if len(pw) < PASSPHRASE_LENGTH and _char_class_count(pw) < 3:
        problems.append(
            "Mix at least 3 of: lowercase, uppercase, digits, symbols — "
            f"or use a passphrase of {PASSPHRASE_LENGTH}+ characters."
        )
    if username and len(username) >= 3:
        uname = username.lower()
        if uname in pw.lower() or uname in pw.lower().translate(_LEET):
            problems.append("Don't include your username in your password.")
    if pw and _is_common(pw):
        problems.append("That password is too common or built on a common word (e.g. 'Password123!').")
    if _has_sequence(pw.lower()):
        problems.append("Avoid keyboard or alphabet sequences like 'abcde', '12345' or 'qwert'.")
    if _REPEAT_RE.search(pw):
        problems.append("Avoid repeating the same character 4 or more times in a row.")
    elif pw and _is_repeated_chunk(pw):
        problems.append("Avoid repeating the same chunk over and over (e.g. 'abc123abc123').")
    elif pw and len(set(pw)) < 6:
        problems.append("Use more distinct characters.")
    return problems
