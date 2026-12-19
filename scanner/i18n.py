# -*- coding: utf-8 -*-
"""AEGIS bilingual UI support.

Translation data is split into deterministic, reviewable modules so each
transport commit can be verified independently. The public interface remains
TRANSLATIONS / ERROR_TRANSLATIONS / t() / register_i18n().
"""
from urllib.parse import urlencode

from flask import request, session

from .i18n_data_1 import T1
from .i18n_data_2 import T2
from .i18n_data_3 import T3
from .i18n_data_4 import T4
from .i18n_data_5 import T5
from .i18n_data_6 import T6
from .i18n_data_7 import T7
from .i18n_data_8 import T8
from .i18n_data_9 import T9
from .i18n_errors import ERROR_TRANSLATIONS

AR = "ar"
EN = "en"
DEFAULT_LANG = AR
SUPPORTED = (AR, EN)

APP_NAME = "AEGIS"
APP_TAGLINE = {
    AR: "منصة الفحص الأخلاقي",
    EN: "Ethical Web Scanner",
}


def _build_translation_table():
    """Merge translation chunks while refusing duplicates and malformed data."""
    merged = {}
    for chunk in (T1, T2, T3, T4, T5, T6, T7, T8, T9):
        if not isinstance(chunk, dict):
            raise TypeError("AEGIS translation chunk must be a dictionary")
        duplicates = merged.keys() & chunk.keys()
        if duplicates:
            raise RuntimeError(
                "Duplicate AEGIS translation keys: "
                + ", ".join(sorted(duplicates)[:10])
            )
        for key, entry in chunk.items():
            if (
                not isinstance(key, str)
                or not key
                or not isinstance(entry, dict)
                or any(
                    not isinstance(entry.get(language), str)
                    for language in SUPPORTED
                )
            ):
                raise ValueError(f"Malformed AEGIS translation entry: {key!r}")
            merged[key] = entry

    # This label is used by the server-rendered site-map type selector. The
    # browser dictionary already contains it, but the server table did not.
    merged.setdefault(
        "sm.type.rpc_endpoints",
        {AR: "نقاط RPC", EN: "RPC endpoints"},
    )
    return merged


TRANSLATIONS = _build_translation_table()


def get_lang():
    """Return the language stored in the current Flask session."""
    language = session.get("lang")
    return language if language in SUPPORTED else DEFAULT_LANG


def resolve_lang(explicit=None):
    """Resolve a validated explicit language before the persisted user choice."""
    if explicit in SUPPORTED:
        return explicit
    return get_lang()


def t(key, **kwargs):
    """Translate a stable key, falling back to the key when it is unknown."""
    entry = TRANSLATIONS.get(key)
    if entry is None:
        return key

    language = get_lang()
    translated = entry.get(language) or entry.get(DEFAULT_LANG) or key
    if kwargs:
        try:
            translated = translated.format(**kwargs)
        except (KeyError, IndexError, ValueError):
            # Keep the untranslated placeholders rather than breaking a page.
            pass
    return translated


def translate_message(message):
    """Translate known server-generated Arabic messages in English mode."""
    if not isinstance(message, str):
        return message
    if get_lang() == EN:
        return ERROR_TRANSLATIONS.get(message, message)
    return message


def build_lang_toggle_url():
    """Build the current URL with the alternate language selected."""
    args = request.args.to_dict(flat=False)
    args["lang"] = [EN if get_lang() == AR else AR]
    return request.path + "?" + urlencode(args, doseq=True)


def register_i18n(app):
    """Register request language persistence and the shared Jinja context."""
    @app.before_request
    def _persist_language_choice():
        requested = request.args.get("lang")
        if requested in SUPPORTED:
            session["lang"] = requested

    @app.context_processor
    def _inject_i18n():
        language = get_lang()
        return {
            "lang": language,
            "t": t,
            "is_rtl": language == AR,
            "lang_toggle_url": build_lang_toggle_url,
            "other_lang": EN if language == AR else AR,
            "app_name": APP_NAME,
            "app_tagline": APP_TAGLINE[language],
        }

    app.jinja_env.filters["msg_tr"] = translate_message
