"""Runtime settings editable in Admin → Settings.

Each setting falls back to its environment variable (app.config) until an
admin saves a value; clearing it reverts to the environment value.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from flask import current_app

from ..audit import record_audit
from ..crypto import decrypt_secret, encrypt_secret, mask_secret
from ..extensions import db
from ..models import AppSetting, User


class SettingError(ValueError):
    pass


@dataclass(frozen=True)
class SettingDef:
    key: str
    config_key: str
    label: str
    kind: str  # "str" | "bool" | "choice" | "int"
    help: str = ""
    choices: tuple[str, ...] = ()
    secret: bool = False
    optional: bool = False  # int only: blank means "off" (stored as "", so the env value can't re-enable it)


SETTINGS: dict[str, SettingDef] = {d.key: d for d in (
    SettingDef("registration_mode", "REGISTRATION_MODE", "Registration", "choice",
               "invite_code: sign-up needs the code below · open: anyone · closed: nobody",
               choices=("invite_code", "open", "closed")),
    SettingDef("registration_code", "REGISTRATION_CODE", "Invite code", "str",
               "Share this with workshop participants. Matching ignores case and spaces."),
    SettingDef("new_accounts_require_approval", "NEW_ACCOUNTS_REQUIRE_APPROVAL", "New accounts need approval",
               "bool", "New accounts can sign in but can't submit until an admin enables them."),
    SettingDef("urlscan_api_key", "URLSCAN_API_KEY", "URLScan API key", "str",
               "Stored encrypted. Leave blank to keep the current key.", secret=True),
    SettingDef("urlscan_visibility", "URLSCAN_SCAN_VISIBILITY", "Visibility of scans we submit", "choice",
               "unlisted is recommended: not in public search, still visible to URLScan's researchers.",
               choices=("unlisted", "private", "public")),
    SettingDef("whois_fallback_enabled", "WHOIS_FALLBACK_ENABLED", "RDAP/WHOIS fallback for domain age", "bool",
               "Look up the registration date via RDAP when URLScan doesn't report a domain age."),
    SettingDef("urlscan_score_review_threshold", "URLSCAN_SCORE_REVIEW_THRESHOLD", "URLScan review threshold", "int",
               "Submissions with an engine score below this value stay unscored until an admin approves them. Default: 70."),
    SettingDef("urlscan_auto_deny_threshold", "URLSCAN_AUTO_DENY_THRESHOLD", "URLScan auto-deny threshold", "int",
               "Submissions with an engine score at or below this value (e.g. -70 covers -100 to -70) are invalidated "
               "automatically as \"Not a cryptoscam\" and never reach the review queue. Must be below the review "
               "threshold. Blank = off (default). Saving also applies it to submissions already waiting for review.",
               optional=True),
)}


def _coerce(definition: SettingDef, value: Any) -> Any:
    if definition.kind == "bool":
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in {"1", "true", "yes", "on"}
    if definition.kind == "int":
        if definition.optional and (value is None or str(value).strip() == ""):
            return None
        try:
            value = int(value)
        except (TypeError, ValueError) as exc:
            raise SettingError(f"{definition.label} must be a whole number.") from exc
        if not -100 <= value <= 100:
            raise SettingError(f"{definition.label} must be between -100 and 100.")
        return value
    value = "" if value is None else str(value).strip()
    if definition.kind == "choice" and value not in definition.choices:
        raise SettingError(f"{definition.label}: choose one of {', '.join(definition.choices)}.")
    if len(value) > 500:
        raise SettingError(f"{definition.label} is too long.")
    return value


def _row(key: str) -> AppSetting | None:
    return db.session.get(AppSetting, key)


def get_setting(key: str) -> Any:
    definition = SETTINGS[key]
    row = _row(key)
    if row is not None:
        value = row.value
        if definition.secret:
            value = decrypt_secret(current_app.config["SECRET_KEY"], value or "")
        if value is not None:
            try:
                return _coerce(definition, value)
            except SettingError:
                pass  # a stored value that no longer validates falls back to env
    return current_app.config.get(definition.config_key)


def setting_source(key: str) -> str:
    return "admin panel" if _row(key) is not None else "environment"


def describe_settings() -> list[dict]:
    """Current values for the settings page (secrets masked)."""
    out = []
    for definition in SETTINGS.values():
        value = get_setting(definition.key)
        out.append({
            "def": definition,
            "value": mask_secret(value) if definition.secret else value,
            "is_set": bool(value),
            "source": setting_source(definition.key),
        })
    return out


def set_setting(key: str, value: Any, *, actor: User | None, reason: str | None = None) -> None:
    definition = SETTINGS[key]
    new_value = _coerce(definition, value)
    old_effective = get_setting(key)
    stored = encrypt_secret(current_app.config["SECRET_KEY"], new_value) if definition.secret else new_value
    if stored is None:
        stored = ""  # value is NOT NULL; "" reads back as an explicit "off"
    row = _row(key)
    if row is None:
        db.session.add(AppSetting(key=key, value=stored, is_secret=definition.secret,
                                  updated_by_id=actor.id if actor else None))
    else:
        row.value = stored
        row.updated_by_id = actor.id if actor else None
    record_audit(
        "settings.update", actor=actor, target_type="setting", target_label=key,
        old_value={"value": mask_secret(old_effective) if definition.secret else old_effective},
        new_value={"value": mask_secret(new_value) if definition.secret else new_value},
        reason=reason,
    )


def clear_setting(key: str, *, actor: User | None) -> None:
    definition = SETTINGS[key]
    row = _row(key)
    if row is None:
        return
    db.session.delete(row)
    record_audit("settings.reset", actor=actor, target_type="setting", target_label=key,
                 new_value={"source": "environment", "secret": definition.secret})


def validate_combination() -> None:
    """Cross-setting rules, checked after saving (caller rolls back on error)."""
    if get_setting("registration_mode") == "invite_code" and not get_setting("registration_code"):
        raise SettingError("Invite-code registration needs an invite code.")
    auto_deny, review = get_setting("urlscan_auto_deny_threshold"), get_setting("urlscan_score_review_threshold")
    if auto_deny is not None and review is not None and auto_deny >= review:
        raise SettingError(f"The URLScan auto-deny threshold ({auto_deny}) must be below the review threshold "
                           f"({review}). Lower it, or leave it blank to turn auto-deny off.")


def invite_code_matches(submitted: str | None) -> bool:
    import hmac

    expected = _normalize_code(get_setting("registration_code") or "")
    return bool(expected) and hmac.compare_digest(_normalize_code(submitted or "").encode(), expected.encode())


def _normalize_code(code: str) -> str:
    return "".join(code.split()).lower()
