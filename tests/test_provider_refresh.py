"""Renewing an expiring provider access token (core/provider_service.py::load_tokens).

This is the path behind the one gap in docs/V1_COMPLETION_REPORT.md: Cloudflare is the only
provider that issues a refresh token, its access token lasts an hour, and the live connection
made during that work was never idle long enough to force a renewal. The adapter's own
`refresh()` was covered (tests/test_provider_clients.py); the service that decides *whether* to
refresh, and then has to persist the result encrypted, was not covered at all.

What must hold: a healthy token is used as-is and costs no network call; a token at or inside the
refresh margin is renewed exactly once; whatever comes back is written back encrypted and bound to
its row; a refresh token the provider does not re-issue is carried forward rather than lost; and
every failure leaves the stored credentials untouched rather than half-written.
"""

from datetime import UTC, datetime, timedelta

import pytest

from core.crypto import TokenCipher
from core.models import ConnectedProvider, User, new_id
from core.provider_service import TOKEN_REFRESH_MARGIN, ProviderServiceError, load_tokens
from providers.base import ProviderError, ProviderTokens

KEY = "4Y1rJ8kKpM0vQxWnZ7sT3uB6dE9gH2jL5oP8rS1vX4c="
NOW = datetime(2026, 10, 26, 12, 0, tzinfo=UTC)


class FakeProvider:
    """Only the two things load_tokens touches: a label for error text, and refresh()."""

    label = "Cloudflare Pages"

    def __init__(self, returns=None, raises=None):
        self.returns, self.raises, self.calls = returns, raises, []

    def refresh(self, refresh_token: str) -> ProviderTokens:
        self.calls.append(refresh_token)
        if self.raises:
            raise self.raises
        return self.returns


@pytest.fixture
def cipher():
    return TokenCipher([KEY])


@pytest.fixture
def connection(session, cipher):
    user = User(email="alice@example.com", password_hash="x")
    session.add(user)
    session.flush()
    # The row's own id is the encryption context, and the token columns are NOT NULL, so the id
    # is chosen up front rather than waiting for a flush that cannot happen without the tokens.
    row_id = new_id()
    row = ConnectedProvider(
        id=row_id, user_id=user.id, provider="cloudflare", provider_account_id="acct-1",
        account_label="Alice's Account", scopes="pages.metadata_read offline_access",
        access_token_encrypted=cipher.encrypt("access-OLD", row_id),
        refresh_token_encrypted=cipher.encrypt("refresh-OLD", row_id),
        token_expires_at=NOW + timedelta(hours=1),
    )
    session.add(row)
    session.flush()
    return row


def test_a_healthy_token_is_returned_without_contacting_the_provider(session, connection, cipher):
    provider = FakeProvider()
    tokens = load_tokens(session, connection, provider, cipher, now=NOW)
    assert tokens.access_token == "access-OLD"
    assert provider.calls == []  # the point: no needless round trip on every scan


def test_a_token_inside_the_refresh_margin_is_renewed(session, connection, cipher):
    """The margin exists so a token that is merely seconds from expiry is not handed to a caller
    who will still be using it when it dies."""
    connection.token_expires_at = NOW + TOKEN_REFRESH_MARGIN - timedelta(seconds=1)
    provider = FakeProvider(ProviderTokens("access-NEW", "refresh-NEW", NOW + timedelta(hours=1)))
    tokens = load_tokens(session, connection, provider, cipher, now=NOW)
    assert provider.calls == ["refresh-OLD"]
    assert tokens.access_token == "access-NEW"


def test_an_already_expired_token_is_renewed(session, connection, cipher):
    connection.token_expires_at = NOW - timedelta(hours=2)
    provider = FakeProvider(ProviderTokens("access-NEW", "refresh-NEW", NOW + timedelta(hours=1)))
    assert load_tokens(session, connection, provider, cipher, now=NOW).access_token == "access-NEW"


def test_the_renewed_token_is_written_back_encrypted_and_bound_to_its_row(session, connection, cipher):
    """The whole point of renewing is that the next request uses the new token, so it has to be
    persisted - and persisted the same way the original was, not in the clear."""
    connection.token_expires_at = NOW - timedelta(minutes=1)
    provider = FakeProvider(ProviderTokens("access-NEW", "refresh-NEW", NOW + timedelta(hours=1)))
    load_tokens(session, connection, provider, cipher, now=NOW)

    assert "access-NEW" not in connection.access_token_encrypted
    assert "refresh-NEW" not in connection.refresh_token_encrypted
    assert cipher.decrypt(connection.access_token_encrypted, connection.id) == "access-NEW"
    assert cipher.decrypt(connection.refresh_token_encrypted, connection.id) == "refresh-NEW"
    assert connection.token_expires_at == NOW + timedelta(hours=1)


def test_a_refresh_token_the_provider_does_not_reissue_is_carried_forward(session, connection, cipher):
    """Cloudflare returns a new access token but not always a new refresh token. Dropping the old
    one would mean the next renewal fails and the person has to reconnect by hand."""
    connection.token_expires_at = NOW - timedelta(minutes=1)
    provider = FakeProvider(ProviderTokens("access-NEW", None, NOW + timedelta(hours=1)))
    tokens = load_tokens(session, connection, provider, cipher, now=NOW)

    assert tokens.refresh_token == "refresh-OLD"
    assert cipher.decrypt(connection.refresh_token_encrypted, connection.id) == "refresh-OLD"


def test_renewing_twice_only_calls_the_provider_once(session, connection, cipher):
    """After a successful renewal the stored expiry is in the future, so the second call must take
    the cheap path. If it did not, every scan would burn a refresh."""
    connection.token_expires_at = NOW - timedelta(minutes=1)
    provider = FakeProvider(ProviderTokens("access-NEW", "refresh-NEW", NOW + timedelta(hours=1)))
    load_tokens(session, connection, provider, cipher, now=NOW)
    load_tokens(session, connection, provider, cipher, now=NOW)
    assert provider.calls == ["refresh-OLD"]


def test_an_expired_token_with_no_refresh_token_asks_for_a_reconnect(session, connection, cipher):
    """Netlify and the pasted-token Vercel path store no refresh token at all."""
    connection.refresh_token_encrypted = None
    connection.token_expires_at = NOW - timedelta(minutes=1)
    with pytest.raises(ProviderServiceError) as exc:
        load_tokens(session, connection, FakeProvider(), cipher, now=NOW)
    assert exc.value.code == "connection_expired"


def test_a_provider_that_refuses_the_refresh_leaves_the_stored_token_alone(session, connection, cipher):
    """A failed renewal must not half-write the row: the old credentials have to survive so a
    later attempt, or a provider outage that ends, can still work."""
    connection.token_expires_at = NOW - timedelta(minutes=1)
    before = connection.access_token_encrypted
    provider = FakeProvider(raises=ProviderError("authorization_failed", "refresh rejected"))
    with pytest.raises(ProviderServiceError):
        load_tokens(session, connection, provider, cipher, now=NOW)
    assert connection.access_token_encrypted == before
    assert cipher.decrypt(connection.access_token_encrypted, connection.id) == "access-OLD"


def test_a_token_that_cannot_be_decrypted_asks_for_a_reconnect(session, connection, cipher):
    """A rotated-away key must read as "connect again", not as a crash."""
    # a different, valid key: simulates the original secret having been rotated away
    other = TokenCipher(["tnqHqi4SdF57HXaW4i3OtJGRRqqzw7hqoqwTyJvKbYw="])
    with pytest.raises(ProviderServiceError) as exc:
        load_tokens(session, connection, FakeProvider(), other, now=NOW)
    assert exc.value.code == "connection_expired"


def test_a_connection_with_no_expiry_recorded_is_never_refreshed(session, connection, cipher):
    """Netlify issues tokens with no stated expiry. Treating "unknown" as "expired" would refresh
    on every single call, against a provider that cannot refresh at all."""
    connection.token_expires_at = None
    provider = FakeProvider()
    assert load_tokens(session, connection, provider, cipher, now=NOW).access_token == "access-OLD"
    assert provider.calls == []
