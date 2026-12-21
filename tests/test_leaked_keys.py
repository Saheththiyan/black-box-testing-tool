import base64
import json

import pytest

from blackbox.checks.leaked_keys import find_keys

BODY = "9aB3cD5eF7gH1jK2mN4pQ6rS8tU0vW3xY5zA7bC9dE1f"


def jwt(role):
    payload = base64.urlsafe_b64encode(json.dumps({"iss": "supabase", "role": role}).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJIUzI1NiJ9.{payload}.{BODY}"


# Prefixes are kept apart from the bodies so that secret scanners do not flag this file.
@pytest.mark.parametrize("name, text", [
    ("AWS access key ID", "AKIA" + "Q3ZT7MNB2XKLW5RD"),
    ("AWS secret access key", "secretAccessKey:'" + BODY[:40] + "'"),
    ("GitHub token", "ghp" + "_" + BODY[:36]),
    ("Slack token", "xoxb" + "-" + BODY[:30]),
    ("OpenAI key", "sk-" + "proj-" + BODY),
    ("Anthropic key", "sk-" + "ant-" + BODY),
    ("Google API key", "AI" + "za" + BODY[:35]),
    ("Private key", "-----BEGIN RSA " + "PRIVATE KEY-----\\n" + BODY),
    ("Supabase service_role token", jwt("service_role")),
])
def test_finds_and_masks(name, text):
    found = find_keys(f"x('{text}');" if "'" not in text else text)
    assert [key[1] for key in found] == [name]
    assert BODY[6:20] not in repr(found) and text not in repr(found)


@pytest.mark.parametrize("text", [
    "AKIA" + "IOSFODNN7EXAMPLE", "sk_" + "live_" + "x" * 24, "pk_" + "live_" + BODY[:24], jwt("anon"),
    "'-----BEGIN PRIVATE KEY-----' + body + '-----END PRIVATE KEY-----'", "password: 'correct-horse-battery'",
    "eyJhbGciOiJIUzI1NiJ9.eyJub3QganNvbiE.aaaaaaaaaaaaaaaaaaaaaaaaaa",
])
def test_ignores_public_and_placeholder_values(text):
    assert find_keys(text) == {}
