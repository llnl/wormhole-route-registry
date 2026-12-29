import inspect
import logging
import pendulum
import pytest

from typing import Annotated
from unittest import mock

from fastapi import Depends, FastAPI, Request, HTTPException, status
from fastapi.testclient import TestClient
from starlette.datastructures import Headers
from joserfc import jwt
from joserfc.jwk import KeySet

from route_registry.models import User
from route_registry.dependencies import (
    AuthenticatorFactory,
    LocalDevAuthenticator,
    TokenOrFallbackAuthenticator,
    TokenServiceAuthenticator,
    require_admin,
    UserJWTAuthenticator,
    PikoJWTAuthenticator,
)

# Treat unawaited coroutine warnings as errors for this file
pytestmark = pytest.mark.filterwarnings(
    "error::RuntimeWarning",
)


@pytest.mark.asyncio
async def test_local_dev_authenticator_returns_configured_user(UOW, a_persisted_user):
    # Setup
    auth = LocalDevAuthenticator(UOW, {"uid": a_persisted_user.uid})

    # Execute
    user = await auth()

    # Verify
    assert user.uid == a_persisted_user.uid


@pytest.mark.asyncio
async def test_local_dev_authenticator_defaults_to_local_username(UOW):
    # Setup
    with mock.patch(
        "route_registry.dependencies.get_local_username", return_value="machine_user"
    ):
        auth = LocalDevAuthenticator(UOW, {})

    # Verify
    assert auth.uid == "machine_user"


@pytest.mark.asyncio
async def test_local_dev_authenticator_401s_when_user_not_seeded(UOW):
    # Setup
    auth = LocalDevAuthenticator(UOW, {"uid": "never_seeded"})

    # Execute and Verify
    with pytest.raises(Exception) as excinfo:
        await auth()
    assert "seed-dev-user" in str(excinfo.value.detail)


@pytest.mark.asyncio
async def test_local_dev_authenticator_requires_no_credential(UOW):
    """FastAPI derives the request contract from __call__'s signature.

    Its only parameter is a Request, which FastAPI injects itself; that is what
    makes the endpoint require no credential. If a header, cookie or query
    parameter ever creeps in, callers start getting 422s.
    """

    auth = LocalDevAuthenticator(UOW, {"uid": "whoever"})
    params = inspect.signature(auth.__call__).parameters

    assert list(params) == ["request"]
    assert params["request"].annotation is Request


@pytest.mark.asyncio
async def test_local_dev_authenticator_works_as_a_token_fallback(UOW, a_persisted_user):
    """TokenOrFallbackAuthenticator passes the request through positionally."""

    auth = LocalDevAuthenticator(UOW, {"uid": a_persisted_user.uid})

    user = await auth(mock.Mock(spec=Request))

    assert user.uid == a_persisted_user.uid


def test_local_dev_authenticator_is_hashable(UOW):
    """FastAPI hashes dependency callables; @define would otherwise break it."""

    assert hash(LocalDevAuthenticator(UOW, {"uid": "whoever"}))


def test_local_dev_is_registered_with_the_factory(base_config):
    """Registration plus a matching config table.

    make_authenticator does config[auth_name], so a registered authenticator
    with no settings.toml section of the same name is a startup KeyError.
    """

    assert AuthenticatorFactory().authenticators["local_dev"] is LocalDevAuthenticator
    assert "local_dev" in base_config["AUTH"]


def test_local_dev_authenticator_built_by_the_factory(UOW, base_config):
    """The real settings.toml table must produce a working authenticator.

    make_authenticator does config[auth_name], so this exercises the wiring a
    developer actually gets from DYNACONF_AUTH__auth_name=local_dev.
    """

    auth_config = base_config["AUTH"] | {"auth_name": "local_dev"}

    with mock.patch(
        "route_registry.dependencies.get_local_username", return_value="machine_user"
    ):
        auth = AuthenticatorFactory().make_authenticator(UOW, auth_config)

    assert isinstance(auth, LocalDevAuthenticator)
    # settings.toml ships uid = "", which must fall through to the machine user
    assert auth.uid == "machine_user"


def test_local_dev_authenticator_warns_loudly_on_setup(UOW, caplog):
    """Turning authentication off must never be silent."""

    auth = LocalDevAuthenticator(UOW, {"uid": "whoever"})

    with caplog.at_level(logging.WARNING, logger="route_registry.dependencies"):
        auth.setup(FastAPI())

    assert "AUTH IS DISABLED" in caplog.text
    assert "whoever" in caplog.text


@pytest.fixture
def make_local_dev_client(UOW, base_config):
    """A minimal app wired the way server.make_app wires the real one."""

    def _fn(uid: str) -> TestClient:
        auth = LocalDevAuthenticator(UOW, {"uid": uid})
        token_auth = TokenServiceAuthenticator(
            base_config["AUTH"]["token_service"], UOW
        )
        fallback = TokenOrFallbackAuthenticator(token_auth, auth)

        app = FastAPI()

        @app.get("/me")
        async def me(user: Annotated[User, Depends(auth)]):
            return {"uid": user.uid}

        @app.get("/community")
        async def community(user: Annotated[User, Depends(fallback)]):
            return {"uid": user.uid}

        @app.get("/admin-only")
        async def admin_only(user: Annotated[User, Depends(require_admin(auth))]):
            return {"uid": user.uid}

        return TestClient(app)

    return _fn


def test_endpoint_needs_no_credential(make_local_dev_client, a_persisted_user):
    """No header, no cookie, no query parameter -- and no 422."""

    resp = make_local_dev_client(a_persisted_user.uid).get("/me")

    assert resp.status_code == 200
    assert resp.json() == {"uid": a_persisted_user.uid}


def test_endpoint_behind_token_fallback_needs_no_credential(
    make_local_dev_client, a_persisted_user
):
    """The community and route routers depend on TokenOrFallbackAuthenticator.

    With no X-Token header it defers to the fallback, which is where the local
    dev authenticator has to work.
    """

    resp = make_local_dev_client(a_persisted_user.uid).get("/community")

    assert resp.status_code == 200
    assert resp.json() == {"uid": a_persisted_user.uid}


def test_admin_endpoint_allows_a_seeded_admin(make_local_dev_client, UOW, make_user):
    admin = make_user(uid="an_admin", is_admin=True)
    with UOW() as uow:
        uow.entity_repo.add(admin)

    resp = make_local_dev_client(admin.uid).get("/admin-only")

    assert resp.status_code == 200


def test_admin_endpoint_rejects_a_seeded_non_admin(
    make_local_dev_client, a_persisted_user
):
    """Seeding with --no-admin must still gate the admin endpoints."""

    assert not a_persisted_user.is_admin

    resp = make_local_dev_client(a_persisted_user.uid).get("/admin-only")

    assert resp.status_code == 403


def test_endpoint_401s_with_the_seed_hint_when_not_seeded(make_local_dev_client):
    resp = make_local_dev_client("never_seeded").get("/me")

    assert resp.status_code == 401
    assert "seed-dev-user" in resp.json()["detail"]


# JWT Authenticators Tests
# (UserJWTAuthenticator and PikoJWTAuthenticator)


def make_request_with_jwt(jwt_token: str, header: str = "x-token") -> Request:
    """Helper to create a mock Request with JWT in header."""
    from unittest.mock import MagicMock

    request = MagicMock(spec=Request)
    request.headers = Headers({header: jwt_token})
    return request


@pytest.fixture
def mock_token_service_jwks(jwt_config):
    """Mock JWKS response from Token Service."""
    import json
    import requests

    resp = requests.Response()
    resp.status_code = 200
    resp._content = json.dumps(jwt_config.jwks.keys).encode()
    return resp


@pytest.fixture
def user_jwt_config():
    """Configuration for UserJWTAuthenticator."""
    return {
        "jwks_url": "http://token-service:5000/.well-known/jwks.json",
        "jwks_cache_ttl": 300,
        "leeway": 300,
    }


@pytest.fixture
def piko_jwt_config(jwt_config):
    """Configuration for PikoJWTAuthenticator."""
    return {
        "leeway": 43200,
    }


@pytest.fixture
def a_jwt(jwt_config, a_persisted_user):
    """Create a valid JWT for testing user authentication."""

    header = {"alg": jwt_config.alg, "kid": jwt_config.active_kid}
    payload = {
        "sub": a_persisted_user.uid,
        "exp": pendulum.now().add(hours=1).int_timestamp,
    }
    return jwt.encode(header, payload, jwt_config.signing_secret)


@pytest.fixture
def a_piko_jwt(jwt_config, a_verified_route):
    """Create a valid Piko JWT for testing route authentication."""

    header = {"alg": jwt_config.alg, "kid": jwt_config.active_kid}
    payload = {
        "sub": a_verified_route.id,
        "exp": pendulum.now().add(hours=1).int_timestamp,
    }
    return jwt.encode(header, payload, jwt_config.signing_secret)


@pytest.fixture
def a_verified_route(UOW, make_route, a_domain):
    """Create a verified route for testing."""
    from route_registry.models import VerificationStatus

    route = make_route(verification_status=VerificationStatus.VERIFIED, domain=a_domain)
    with UOW() as uow:
        uow.route_repo.add(route)

    return route


@pytest.fixture
def task_proxy():
    """Create a mock task proxy for testing."""
    from unittest import mock

    return mock.MagicMock()


# UserJWTAuthenticator Tests


@pytest.mark.asyncio
async def test_user_jwt_authenticator_returns_user_for_valid_jwt(
    UOW, a_persisted_user, user_jwt_config, mock_token_service_jwks, a_jwt
):
    """Test UserJWTAuthenticator returns User object for valid JWT."""
    with mock.patch("route_registry.dependencies.requests.get") as mock_get:
        mock_get.return_value = mock_token_service_jwks
        jwt_auth = UserJWTAuthenticator(config=user_jwt_config, UOW=UOW)
        request = make_request_with_jwt(a_jwt)
        user = await jwt_auth(request)

    assert user
    assert user.uid == a_persisted_user.uid


@pytest.mark.asyncio
async def test_user_jwt_authenticator_fetches_remote_jwks(
    UOW, a_persisted_user, user_jwt_config, mock_token_service_jwks, a_jwt
):
    """Test UserJWTAuthenticator fetches JWKS from Token Service."""
    with mock.patch("route_registry.dependencies.requests.get") as mock_get:
        mock_get.return_value = mock_token_service_jwks
        jwt_auth = UserJWTAuthenticator(config=user_jwt_config, UOW=UOW)
        await jwt_auth(make_request_with_jwt(a_jwt))

    mock_get.assert_called_once()
    call_args = mock_get.call_args
    assert user_jwt_config["jwks_url"] in str(call_args)


@pytest.mark.asyncio
async def test_user_jwt_authenticator_raises_401_when_user_not_found(
    UOW, user_jwt_config, mock_token_service_jwks, jwt_config
):
    """Test UserJWTAuthenticator raises 401 when user doesn't exist in DB."""
    # Create JWT for non-existent user
    header = {"alg": jwt_config.alg, "kid": jwt_config.active_kid}
    payload = {
        "sub": "nonexistent_user",
        "exp": pendulum.now().add(hours=1).int_timestamp,
    }
    fake_jwt = jwt.encode(header, payload, jwt_config.signing_secret)

    with mock.patch("route_registry.dependencies.requests.get") as mock_get:
        mock_get.return_value = mock_token_service_jwks
        jwt_auth = UserJWTAuthenticator(config=user_jwt_config, UOW=UOW)

        with pytest.raises(HTTPException) as excinfo:
            await jwt_auth(make_request_with_jwt(fake_jwt))
        assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.asyncio
async def test_user_jwt_authenticator_raises_401_on_invalid_jwt(
    UOW, user_jwt_config, mock_token_service_jwks
):
    """Test UserJWTAuthenticator raises 401 for invalid JWT."""
    with mock.patch("route_registry.dependencies.requests.get") as mock_get:
        mock_get.return_value = mock_token_service_jwks
        jwt_auth = UserJWTAuthenticator(config=user_jwt_config, UOW=UOW)

        with pytest.raises(HTTPException) as excinfo:
            await jwt_auth(make_request_with_jwt("invalid.jwt.token"))
        assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.asyncio
async def test_user_jwt_authenticator_reads_only_the_configured_header(
    UOW, a_persisted_user, user_jwt_config, jwt_config, a_jwt
):
    jwt_auth = UserJWTAuthenticator(
        config={**user_jwt_config, "header": "x-custom"},
        UOW=UOW,
        jwks=KeySet.import_key_set(jwt_config.jwks.keys),
    )

    user = await jwt_auth(make_request_with_jwt(a_jwt, "x-custom"))
    assert user.uid == a_persisted_user.uid

    with pytest.raises(HTTPException) as excinfo:
        await jwt_auth(make_request_with_jwt(a_jwt, "x-token"))
    assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "x_token,expected",
    [("header.payload.signature", "fallback"), ("id.secret", "token_service")],
)
async def test_x_token_is_routed_by_credential_type(x_token, expected):
    """Holepunch sends a JWT in the same header `wh` uses for access tokens."""
    auth = TokenOrFallbackAuthenticator(
        mock.AsyncMock(return_value="token_service"),
        mock.AsyncMock(return_value="fallback"),
    )

    assert await auth(make_request_with_jwt(x_token)) == expected


def test_user_jwt_authenticator_is_registered_in_factory():
    """Test UserJWTAuthenticator is registered in the factory."""
    factory = AuthenticatorFactory()
    assert "user_jwt" in factory.authenticators
    assert factory.authenticators["user_jwt"] is UserJWTAuthenticator


def test_user_jwt_is_registered_with_the_factory(base_config):
    """Test user_jwt config section exists for factory lookup."""
    assert "user_jwt" in base_config["AUTH"]


# PikoJWTAuthenticator Tests


@pytest.mark.asyncio
async def test_piko_jwt_authenticator_returns_route_for_valid_jwt(
    UOW, a_verified_route, piko_jwt_config, jwt_config, a_piko_jwt, task_proxy
):
    """Test PikoJWTAuthenticator returns Route object for valid Piko JWT."""
    jwt_auth = PikoJWTAuthenticator(
        config=piko_jwt_config,
        UOW=UOW,
        jwks=KeySet.import_key_set(jwt_config.jwks.keys),
        task_proxy=task_proxy,
    )

    route = await jwt_auth(a_piko_jwt)

    assert route
    assert route.id == a_verified_route.id


@pytest.mark.asyncio
async def test_piko_jwt_authenticator_uses_in_memory_jwks(
    UOW, a_verified_route, piko_jwt_config, jwt_config, a_piko_jwt, task_proxy
):
    """Test PikoJWTAuthenticator uses in-memory JWKS (not remote)."""
    jwt_auth = PikoJWTAuthenticator(
        config=piko_jwt_config,
        UOW=UOW,
        jwks=KeySet.import_key_set(jwt_config.jwks.keys),
        task_proxy=task_proxy,
    )

    with mock.patch("route_registry.dependencies.requests") as mock_requests:
        route = await jwt_auth(a_piko_jwt)

    # Verify no HTTP requests were made
    mock_requests.get.assert_not_called()
    assert route.id == a_verified_route.id


@pytest.mark.asyncio
async def test_piko_jwt_authenticator_raises_401_for_unverified_route(
    UOW, piko_jwt_config, jwt_config, make_route, a_domain, task_proxy
):
    """Test PikoJWTAuthenticator raises 401 for unverified routes."""
    from route_registry.models import VerificationStatus

    # Create an unverified route and persist it
    unverified_route = make_route(
        verification_status=VerificationStatus.UNVERIFIED, domain=a_domain
    )
    with UOW() as uow:
        uow.route_repo.add(unverified_route)

    # Create JWT for the unverified route
    header = {"alg": jwt_config.alg, "kid": jwt_config.active_kid}
    payload = {
        "sub": unverified_route.id,
        "exp": pendulum.now().add(hours=1).int_timestamp,
    }
    unverified_jwt = jwt.encode(header, payload, jwt_config.signing_secret)

    jwt_auth = PikoJWTAuthenticator(
        config=piko_jwt_config,
        UOW=UOW,
        jwks=KeySet.import_key_set(jwt_config.jwks.keys),
        task_proxy=task_proxy,
    )

    with pytest.raises(HTTPException) as excinfo:
        await jwt_auth(unverified_jwt)
    assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert "unverified route" in excinfo.value.detail.lower()


@pytest.mark.asyncio
async def test_piko_jwt_authenticator_raises_401_when_route_not_found(
    UOW, piko_jwt_config, jwt_config, task_proxy
):
    """Test PikoJWTAuthenticator raises 401 when route doesn't exist."""

    # Create JWT for non-existent route
    header = {"alg": jwt_config.alg, "kid": jwt_config.active_kid}
    payload = {
        "sub": "nonexistent-route-id",
        "exp": pendulum.now().add(hours=1).int_timestamp,
    }
    fake_jwt = jwt.encode(header, payload, jwt_config.signing_secret)

    jwt_auth = PikoJWTAuthenticator(
        config=piko_jwt_config,
        UOW=UOW,
        jwks=KeySet.import_key_set(jwt_config.jwks.keys),
        task_proxy=task_proxy,
    )

    with pytest.raises(HTTPException) as excinfo:
        await jwt_auth(fake_jwt)
    assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.asyncio
async def test_piko_jwt_authenticator_raises_401_on_invalid_jwt(
    UOW, piko_jwt_config, jwt_config, task_proxy
):
    """Test PikoJWTAuthenticator raises 401 for invalid JWT."""
    jwt_auth = PikoJWTAuthenticator(
        config=piko_jwt_config,
        UOW=UOW,
        jwks=KeySet.import_key_set(jwt_config.jwks.keys),
        task_proxy=task_proxy,
    )

    with pytest.raises(HTTPException) as excinfo:
        await jwt_auth("invalid.piko.jwt")
    assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


def test_piko_jwt_authenticator_is_hashable(
    UOW, piko_jwt_config, jwt_config, task_proxy
):
    """Test PikoJWTAuthenticator is hashable (required by FastAPI)."""
    jwt_auth = PikoJWTAuthenticator(
        config=piko_jwt_config,
        UOW=UOW,
        jwks=KeySet.import_key_set(jwt_config.jwks.keys),
        task_proxy=task_proxy,
    )
    assert hash(jwt_auth)


# Optional aud/iss validation tests


@pytest.mark.asyncio
async def test_user_jwt_authenticator_validates_issuer(
    UOW, a_persisted_user, user_jwt_config, mock_token_service_jwks
):
    """Test UserJWTAuthenticator validates issuer claim when configured."""
    config_with_issuer = {**user_jwt_config, "issuer": "https://expected-issuer.com"}

    with mock.patch("route_registry.dependencies.requests.get") as mock_get:
        mock_get.return_value = mock_token_service_jwks
        jwt_auth = UserJWTAuthenticator(config=config_with_issuer, UOW=UOW)

        with mock.patch("route_registry.dependencies.jwt.decode") as mock_decode:
            mock_token = mock.MagicMock()
            mock_token.claims = {
                "sub": a_persisted_user.uid,
                "iss": "https://wrong-issuer.com",
            }
            mock_decode.return_value = mock_token

            with pytest.raises(HTTPException) as excinfo:
                await jwt_auth(make_request_with_jwt("some.jwt.token"))
            assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.asyncio
async def test_user_jwt_authenticator_accepts_valid_issuer(
    UOW, a_persisted_user, user_jwt_config, mock_token_service_jwks, jwt_config
):
    """Test UserJWTAuthenticator accepts JWT with correct issuer."""

    config_with_issuer = {**user_jwt_config, "issuer": "https://expected-issuer.com"}

    # Create JWT with matching issuer
    header = {"alg": jwt_config.alg, "kid": jwt_config.active_kid}
    payload = {
        "sub": a_persisted_user.uid,
        "iss": "https://expected-issuer.com",
        "exp": pendulum.now().add(hours=1).int_timestamp,
    }
    valid_jwt = jwt.encode(header, payload, jwt_config.signing_secret)

    with mock.patch("route_registry.dependencies.requests.get") as mock_get:
        mock_get.return_value = mock_token_service_jwks
        jwt_auth = UserJWTAuthenticator(config=config_with_issuer, UOW=UOW)

        user = await jwt_auth(make_request_with_jwt(valid_jwt))
        assert user.uid == a_persisted_user.uid


@pytest.mark.asyncio
async def test_user_jwt_authenticator_validates_audience(
    UOW, a_persisted_user, user_jwt_config, mock_token_service_jwks
):
    """Test UserJWTAuthenticator validates audience claim when configured."""
    config_with_aud = {**user_jwt_config, "audience": "wormhole-api"}

    with mock.patch("route_registry.dependencies.requests.get") as mock_get:
        mock_get.return_value = mock_token_service_jwks
        jwt_auth = UserJWTAuthenticator(config=config_with_aud, UOW=UOW)

        with mock.patch("route_registry.dependencies.jwt.decode") as mock_decode:
            mock_token = mock.MagicMock()
            mock_token.claims = {"sub": a_persisted_user.uid, "aud": "wrong-audience"}
            mock_decode.return_value = mock_token

            with pytest.raises(HTTPException) as excinfo:
                await jwt_auth(make_request_with_jwt("some.jwt.token"))
            assert excinfo.value.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.asyncio
async def test_user_jwt_authenticator_accepts_multiple_audiences(
    UOW, a_persisted_user, user_jwt_config, mock_token_service_jwks, jwt_config
):
    """Test UserJWTAuthenticator accepts JWT when audience matches one of multiple."""

    config_with_aud = {**user_jwt_config, "audience": ["api", "web", "mobile"]}

    # Create JWT with audience matching one of the allowed values
    header = {"alg": jwt_config.alg, "kid": jwt_config.active_kid}
    payload = {
        "sub": a_persisted_user.uid,
        "aud": "web",
        "exp": pendulum.now().add(hours=1).int_timestamp,
    }
    valid_jwt = jwt.encode(header, payload, jwt_config.signing_secret)

    with mock.patch("route_registry.dependencies.requests.get") as mock_get:
        mock_get.return_value = mock_token_service_jwks
        jwt_auth = UserJWTAuthenticator(config=config_with_aud, UOW=UOW)

        user = await jwt_auth(make_request_with_jwt(valid_jwt))
        assert user.uid == a_persisted_user.uid
