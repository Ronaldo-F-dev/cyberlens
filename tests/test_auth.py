from cyberlens.core.auth import looks_like_login_form
from cyberlens.core.models import DiscoveredForm, FormField


def test_looks_like_login_form_by_url_keyword():
    form = DiscoveredForm(page_url="https://target.test/login", action="https://target.test/login")
    assert looks_like_login_form(form) is True


def test_looks_like_login_form_by_lone_password_field():
    form = DiscoveredForm(
        page_url="https://target.test/account-access",
        action="https://target.test/account-access",
        fields=[FormField(name="email", type="email"), FormField(name="password", type="password")],
    )
    assert looks_like_login_form(form) is True


def test_registration_form_not_treated_as_login():
    form = DiscoveredForm(
        page_url="https://target.test/join",
        action="https://target.test/join",
        fields=[
            FormField(name="password", type="password"),
            FormField(name="confirm_password", type="password"),
        ],
    )
    assert looks_like_login_form(form) is False


def test_form_without_password_not_treated_as_login():
    form = DiscoveredForm(
        page_url="https://target.test/contact",
        action="https://target.test/contact",
        fields=[FormField(name="email", type="email"), FormField(name="message", type="text")],
    )
    assert looks_like_login_form(form) is False
