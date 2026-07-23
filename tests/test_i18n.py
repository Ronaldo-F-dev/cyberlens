from cyberlens.core.i18n import DEFAULT_LANGUAGE, SUPPORTED_LANGUAGES, get_strings


def test_get_strings_returns_english_by_default():
    assert get_strings("en")["report_title"] == "Pentest Report"


def test_get_strings_returns_french():
    assert get_strings("fr")["report_title"] == "Rapport de Pentest"


def test_get_strings_falls_back_to_english_for_unknown_language():
    assert get_strings("de") == get_strings(DEFAULT_LANGUAGE)


def test_every_supported_language_has_the_same_keys():
    english_keys = set(get_strings("en").keys())
    for language in SUPPORTED_LANGUAGES:
        assert set(get_strings(language).keys()) == english_keys, language


def test_every_supported_language_has_all_severity_labels():
    for language in SUPPORTED_LANGUAGES:
        labels = get_strings(language)["severity_labels"]
        assert set(labels.keys()) == {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def test_methodology_rows_have_matching_length_across_languages():
    en_rows = get_strings("en")["methodology_rows"]
    fr_rows = get_strings("fr")["methodology_rows"]
    assert len(en_rows) == len(fr_rows)
