"""Ensures every entry in SECRET_PATTERNS actually matches a representative
sample of the secret it claims to detect — catches regex typos directly
instead of only via whichever scanner happens to exercise the pattern."""

import pytest

from cyberlens.core.patterns import SECRET_PATTERNS, find_bearer_token, mask

_SAMPLES = {
    "Stripe secret key": "sk_test_4eC39HqLyjWDarjtT1zdp7dc",
    "AWS access key": "AKIAIOSFODNN7EXAMPLE",
    "Generic private key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA",
    "Google API key": "AIzaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY",
    "GitHub personal access token": "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
    "GitHub fine-grained token": "github_pat_11ABCDEFG0abcdefghijklmnopqrstuvwxyz",
    "Firebase config": '{"apiKey": "AIzaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY", "authDomain": "x.firebaseio.com"}',
    "Slack token": "xoxb-123456789012-1234567890123-abcdefghijklmnopqrstuvwx",
}


@pytest.mark.parametrize("label", [p[0] for p in SECRET_PATTERNS])
def test_pattern_matches_its_own_sample(label):
    sample = _SAMPLES.get(label)
    assert sample is not None, f"add a sample string for {label!r} to this test"
    pattern = next(p for p in SECRET_PATTERNS if p[0] == label)[1]
    assert pattern.search(sample), f"{label} pattern did not match its sample: {sample!r}"


def test_every_pattern_has_a_sample():
    labels = {p[0] for p in SECRET_PATTERNS}
    assert labels == set(_SAMPLES.keys())


def test_mask_short_value_fully_masked():
    assert mask("short") == "*****"


def test_mask_long_value_keeps_prefix_and_suffix():
    masked = mask("sk_test_4eC39HqLyjWDarjtT1zdp7dc")
    assert masked.startswith("sk_tes")
    assert masked.endswith("7dc")
    assert "*" in masked


def test_find_bearer_token_matches_sensitive_key_name():
    storage = {"theme": "dark", "access_token": "a" * 40}
    assert find_bearer_token(storage) == "a" * 40


def test_find_bearer_token_ignores_short_values():
    storage = {"auth_flag": "yes"}
    assert find_bearer_token(storage) is None


def test_find_bearer_token_none_when_no_sensitive_keys():
    storage = {"theme": "dark", "locale": "en"}
    assert find_bearer_token(storage) is None
