from cyberlens.core.form_interaction import field_selector, matches_submit_keyword, synthetic_value
from cyberlens.core.models import FormField


def test_matches_submit_keyword_french_and_english():
    assert matches_submit_keyword("S'inscrire") is True
    assert matches_submit_keyword("Create Account") is True
    assert matches_submit_keyword("Se connecter") is True
    assert matches_submit_keyword("Cancel") is False


def test_field_selector_uses_name_by_default():
    field = FormField(name="email", type="email")
    assert field_selector(field) == '[name="email"]'


def test_field_selector_uses_override_when_present():
    field = FormField(name="votre@email.com", type="email", selector='[placeholder="votre@email.com"]')
    assert field_selector(field) == '[placeholder="votre@email.com"]'


def test_synthetic_value_email_field():
    value = synthetic_value("email", "email", "abc123")
    assert value.endswith("@example.com")
    assert "abc123" in value


def test_synthetic_value_password_field():
    assert synthetic_value("password", "password", "abc123") == "CyberLens-Test-9f3a!"
