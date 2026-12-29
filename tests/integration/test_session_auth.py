"""Which credentials may reach each user endpoint when auth_name is user_jwt."""

import copy
import json
from unittest import mock

import pendulum
import pytest
import requests
from fastapi.testclient import TestClient
from joserfc import jwt

from route_registry.server import make_app

HEADER = "x-token"
ADMIN = "/api/v1/admin"
SESSION_ONLY = [
    ("POST", f"{ADMIN}/token", {"json": {"name": "a", "role": "ANY"}}),
    ("GET", f"{ADMIN}/token", {}),
    ("DELETE", f"{ADMIN}/token/some-value", {}),
    ("PUT", f"{ADMIN}/users/an_admin/admin", {}),
    ("DELETE", f"{ADMIN}/users/an_admin/admin", {}),
]


@pytest.fixture
def task_proxy():
    return mock.MagicMock()


@pytest.fixture
def client(UOW, base_config, jwt_config, task_proxy):
    config = copy.deepcopy(base_config)
    config["AUTH"]["auth_name"] = "user_jwt"
    # Route Registry's own keys. The settings ship without any.
    config["AUTH"]["jwt"] = jwt_config.config

    # Stands in for Token Service's JWKS endpoint
    resp = requests.Response()
    resp.status_code = 200
    resp._content = json.dumps(jwt_config.jwks.keys).encode()

    with mock.patch("route_registry.dependencies.requests.get", return_value=resp):
        app = make_app(UOW, config, task_proxy)
        yield TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def make_headers(UOW, make_user, jwt_config):
    """Headers for an admin user, as issued by Token Service."""
    admin = make_user(uid="an_admin", is_admin=True)
    with UOW() as uow:
        uow.entity_repo.add(admin)

    def _fn(**claims):
        payload = {
            "sub": "an_admin",
            "exp": pendulum.now().add(minutes=5).int_timestamp,
            **claims,
        }
        header = {"alg": jwt_config.alg, "kid": jwt_config.active_kid}
        return {HEADER: jwt.encode(header, payload, jwt_config.signing_secret)}

    return _fn


@pytest.mark.parametrize("claims", [{"auth_type": "token"}, {}])
@pytest.mark.parametrize("method,path,kwargs", SESSION_ONLY)
def test_admin_operations_refuse_other_jwts(
    client, make_headers, method, path, kwargs, claims
):
    """An admin's access token, or a JWT that predates the claim, is refused."""
    resp = client.request(method, path, headers=make_headers(**claims), **kwargs)

    assert resp.status_code == 403
    assert resp.json()["detail"] == "This operation requires a login session"


@pytest.mark.parametrize("method,path,kwargs", SESSION_ONLY)
def test_admin_operations_accept_a_session(client, make_headers, method, path, kwargs):
    headers = make_headers(auth_type="session")
    resp = client.request(method, path, headers=headers, **kwargs)

    assert resp.status_code not in (401, 403)


@pytest.mark.parametrize("auth_type", ["session", "token"])
@pytest.mark.parametrize("path", ["/api/v1/community", "/api/v2/route"])
def test_user_endpoints_accept_either(client, make_headers, path, auth_type):
    resp = client.get(path, headers=make_headers(auth_type=auth_type))

    assert resp.status_code == 200


def test_register_accepts_the_jwt_from_holepunch(
    client, make_headers, a_persisted_domain
):
    """Holepunch swaps `wh`'s access token for a JWT before it gets here."""
    resp = client.post(
        "/api/v2/route",
        headers=make_headers(auth_type="token"),
        json={"name": "myroute"},
    )

    assert resp.status_code == 200
    assert resp.json()["endpoint"]
