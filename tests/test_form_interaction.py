from cyberlens.core.form_interaction import field_selector, matches_submit_keyword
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
