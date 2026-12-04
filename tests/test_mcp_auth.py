# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

"""
Identity resolution for the MCP layer.

Tokens are never stored in plaintext. AgentToken.token_hash holds
sha256(plaintext); the plaintext exists only transiently, as a
`user.agent_token_plaintext` attribute set once at mint time (by the
post_save signal on create, or by services.mint_agent_token() directly
on regeneration) -- long enough for the calling view to flash it once.
After that response nothing persists it; a lost token can only be
replaced, never recovered.

This file tests resolve_agent_token in isolation from the MCP transport
(see tests/test_mcp_tools.py, not written yet, for the six-tool wiring).
"""

import logging

import pytest

from django.contrib.auth.models import User

from threatintel import services
from threatintel.models import AgentToken


# ---------- resolve_agent_token: happy path ----------

@pytest.mark.django_db
def test_resolve_agent_token_returns_the_owning_user():
    alice = User.objects.create_user(username="alice", password="x")

    assert services.resolve_agent_token(alice.agent_token_plaintext) == alice


@pytest.mark.django_db
def test_resolve_agent_token_distinguishes_between_users():
    alice = User.objects.create_user(username="alice", password="x")
    bob = User.objects.create_user(username="bob", password="x")

    assert services.resolve_agent_token(alice.agent_token_plaintext) == alice
    assert services.resolve_agent_token(bob.agent_token_plaintext) == bob
    assert services.resolve_agent_token(alice.agent_token_plaintext) != bob


@pytest.mark.django_db
def test_resolve_agent_token_is_stateless_across_repeated_calls():
    alice = User.objects.create_user(username="alice", password="x")
    plaintext = alice.agent_token_plaintext

    assert (
        services.resolve_agent_token(plaintext)
        == services.resolve_agent_token(plaintext)
        == alice
    )


# ---------- resolve_agent_token: rejection ----------

@pytest.mark.django_db
@pytest.mark.parametrize("bad_token", ["", "not-a-real-token", "0", " "])
def test_resolve_agent_token_rejects_unknown_strings(bad_token):
    User.objects.create_user(username="alice", password="x")

    assert services.resolve_agent_token(bad_token) is None


@pytest.mark.django_db
def test_resolve_agent_token_rejects_none():
    User.objects.create_user(username="alice", password="x")

    assert services.resolve_agent_token(None) is None


@pytest.mark.django_db
def test_resolve_agent_token_is_case_sensitive():
    alice = User.objects.create_user(username="alice", password="x")
    plaintext = alice.agent_token_plaintext

    assert services.resolve_agent_token(plaintext) == alice
    assert services.resolve_agent_token(plaintext.swapcase()) is None


@pytest.mark.django_db
def test_resolve_agent_token_returns_none_after_user_is_deleted():
    alice = User.objects.create_user(username="alice", password="x")
    plaintext = alice.agent_token_plaintext

    alice.delete()

    assert services.resolve_agent_token(plaintext) is None


@pytest.mark.django_db
def test_resolve_agent_token_returns_none_after_regeneration_invalidates_it():
    alice = User.objects.create_user(username="alice", password="x")
    old_plaintext = alice.agent_token_plaintext

    services.mint_agent_token(alice)

    assert services.resolve_agent_token(old_plaintext) is None


@pytest.mark.django_db
def test_resolving_a_token_never_logs_the_raw_value(caplog):
    alice = User.objects.create_user(username="alice", password="x")
    plaintext = alice.agent_token_plaintext

    with caplog.at_level(logging.DEBUG):
        services.resolve_agent_token(plaintext)
        services.resolve_agent_token("some-bad-token-value")

    assert plaintext not in caplog.text
    assert "some-bad-token-value" not in caplog.text


# ---------- the primitives themselves ----------

@pytest.mark.django_db
def test_mint_agent_token_returns_a_plaintext_that_hashes_to_the_stored_value():
    alice = User.objects.create_user(username="alice", password="x")

    new_plaintext = services.mint_agent_token(alice)

    assert AgentToken.objects.get(user=alice).token_hash == services.hash_agent_token(new_plaintext)


def test_hash_agent_token_is_deterministic():
    assert services.hash_agent_token("same-input") == services.hash_agent_token("same-input")


def test_hash_agent_token_differs_for_different_input():
    assert services.hash_agent_token("input-one") != services.hash_agent_token("input-two")
