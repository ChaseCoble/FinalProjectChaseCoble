# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

"""
Identity resolution for the MCP layer.

Every MCP tool call carries an explicit `token` argument instead of a
Django session, because each stdio call is a fresh, stateless process
round-trip with no cookie/session state to carry identity. This file
tests the single function responsible for turning that bare string into
a concrete User, in isolation from the MCP transport itself (see
tests/test_mcp_tools.py, not written yet, for the wiring into the six
tools).

Assumption pinned here, not yet confirmed against the model: AgentToken's
token field is named `token`. If it's named something else, fix the field
name here and in services.py together -- don't silently rename the test
to match a wrong guess.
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
    token = AgentToken.objects.get(user=alice).token

    assert services.resolve_agent_token(token) == alice


@pytest.mark.django_db
def test_resolve_agent_token_distinguishes_between_users():
    alice = User.objects.create_user(username="alice", password="x")
    bob = User.objects.create_user(username="bob", password="x")
    alice_token = AgentToken.objects.get(user=alice).token
    bob_token = AgentToken.objects.get(user=bob).token

    assert services.resolve_agent_token(alice_token) == alice
    assert services.resolve_agent_token(bob_token) == bob
    assert services.resolve_agent_token(alice_token) != bob


@pytest.mark.django_db
def test_resolve_agent_token_is_stateless_across_repeated_calls():
    alice = User.objects.create_user(username="alice", password="x")
    token = AgentToken.objects.get(user=alice).token

    assert services.resolve_agent_token(token) == services.resolve_agent_token(token) == alice


# ---------- resolve_agent_token: rejection ----------

@pytest.mark.django_db
@pytest.mark.parametrize("bad_token", ["", "not-a-real-token", "0", " "])
def test_resolve_agent_token_rejects_unknown_strings(bad_token):
    User.objects.create_user(username="alice", password="x")  # a real token exists, just not this one

    assert services.resolve_agent_token(bad_token) is None


@pytest.mark.django_db
def test_resolve_agent_token_rejects_none():
    User.objects.create_user(username="alice", password="x")

    assert services.resolve_agent_token(None) is None


@pytest.mark.django_db
def test_resolve_agent_token_is_case_sensitive():
    alice = User.objects.create_user(username="alice", password="x")
    at = AgentToken.objects.get(user=alice)
    at.token = "abc123deadbeef"
    at.save()

    assert services.resolve_agent_token("abc123deadbeef") == alice
    assert services.resolve_agent_token("ABC123DEADBEEF") is None


@pytest.mark.django_db
def test_resolve_agent_token_returns_none_after_user_is_deleted():
    alice = User.objects.create_user(username="alice", password="x")
    token = AgentToken.objects.get(user=alice).token

    alice.delete()

    assert services.resolve_agent_token(token) is None


# ---------- resolve_agent_token: never logs the raw token ----------

@pytest.mark.django_db
def test_resolving_a_token_never_logs_the_raw_value(caplog):
    alice = User.objects.create_user(username="alice", password="x")
    token = AgentToken.objects.get(user=alice).token

    with caplog.at_level(logging.DEBUG):
        services.resolve_agent_token(token)
        services.resolve_agent_token("some-bad-token-value")

    assert token not in caplog.text
    assert "some-bad-token-value" not in caplog.text
