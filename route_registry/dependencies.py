import logging
import requests

from cachetools import TTLCache, cached
from requests.exceptions import HTTPError, InvalidJSONError
from functools import wraps
from types import MethodType

from fastapi import FastAPI, Request, HTTPException, Header, APIRouter, status
from fastapi.responses import RedirectResponse
from attrs import define, field
from joserfc import jwt
from joserfc.jwk import KeySet
from joserfc.errors import JoseError
from authlib.integrations.starlette_client import StarletteOAuth2App, OAuth
from starlette.middleware.sessions import SessionMiddleware
from urllib.parse import unquote

from typing import Annotated

from .celery import TaskProxy
from .models import VerificationStatus, User, Route, AdminRole, AdminToken, AuthType
from .store.repository import NotFound
from .service.uow import BaseUOW
from .services import (
    validate_admin_token,
    get_admin_token,
)
from .utils import get_local_username

logger = logging.getLogger(__name__)


@define
class AdminTokenAuthenticator:
    """Performs Admin Token Authentication."""

    UOW: BaseUOW

    def __hash__(self):
        return hash(self.__class__.__name__)

    async def __call__(self, x_token: Annotated[str, Header()]) -> AdminToken:
        """Performs admin token authentication."""
        with self.UOW() as uow:
            try:
                if not validate_admin_token(uow, x_token):
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Invalid Token",
                    )
            except ValueError:
                # TODO add logging to stdout that token is in an invalid format
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid Token",
                )
            return get_admin_token(uow, x_token)


@define
class AuthenticatorFactoryException(Exception):
    """AuthenticatorFactory base exception."""

    msg: str


@define
class AuthenticatorNotFound(AuthenticatorFactoryException):
    """Authenticator not found exception."""

    pass


@define
class BaseUserAuthDependency:
    UOW: BaseUOW
    config: dict

    def __call__(self, request: Request) -> User:
        raise NotImplementedError()

    def setup(self, app: FastAPI) -> None:
        """Apply additional setup required for the authenticator to work.

        This hook allows for configuring middleware, routing or exception handlers
        that cannot otherwise be performed on initializing the class.
        """
        pass


@define(slots=False)
class BaseJWTAuthenticator:
    """Base class for JWT authentication.

    Handles core JWT validation logic including JWKS fetching (or in-memory),
    signature verification, and claims validation. Subclasses override
    __call__() to transform validated claims into domain objects.
    """

    config: dict
    jwks_url: str = field(kw_only=True)
    jwks_cache_ttl: int = field(kw_only=True)
    leeway: int = field(kw_only=True)
    claims_registry: jwt.JWTClaimsRegistry = field(kw_only=True)

    def __hash__(self):
        return hash(self.__class__.__name__)

    @jwks_url.default
    def _jwks_url(self):
        return self.config.get("jwks_url", "")

    @jwks_cache_ttl.default
    def _jwks_cache_ttl(self):
        return self.config.get("jwks_cache_ttl", 300)

    @leeway.default
    def _leeway(self):
        return self.config.get("leeway", 43_200)

    @claims_registry.default
    def _claims_registry(self):
        """Build claims registry with optional aud/iss validation.

        Checks config for 'issuer' and 'audience' to enable validation.
        This allows different authenticator instances to have different
        validation requirements (e.g., strict for oauth2-proxy, relaxed for users).
        """
        options = {
            "sub": {"essential": True},
            "exp": {"essential": True},
            "leeway": self.leeway,
        }

        # Optional issuer validation
        if iss := self.config.get("issuer"):
            options["iss"] = {"essential": True, "value": iss}

        # Optional audience validation (can be string or list)
        if aud := self.config.get("audience"):
            options["aud"] = {
                "essential": True,
                "values": aud if isinstance(aud, list) else [aud],
            }

        return jwt.JWTClaimsRegistry(**options)

    def __attrs_post_init__(self):
        """Attrs post init - wrap get_jwks with TTL cache."""
        cache = TTLCache(maxsize=1, ttl=self.jwks_cache_ttl)
        wrapped = MethodType(cached(cache)(self.__class__.get_jwks), self)
        object.__setattr__(self, "get_jwks", wrapped)

    def get_jwks(self) -> KeySet:
        """Fetch JWKS from remote URL.

        This method is wrapped with a timed LRU cache in __attrs_post_init__.

        Raises:
            HTTPException: 503 if JWKS fetch times out or fails
        """
        try:
            resp = requests.get(f"{self.jwks_url}", timeout=5)
            resp.raise_for_status()
            return KeySet.import_key_set(resp.json())
        except requests.exceptions.RequestException as e:
            # Covers: Timeout, ConnectionError, HTTPError, MissingSchema, etc.
            logger.error(f"Failed to fetch JWKS from {self.jwks_url}: {e}")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Unable to fetch JWKS for token validation",
            )
        except (ValueError, KeyError) as e:
            # Covers: JSONDecodeError (ValueError subclass), malformed JWKS, missing keys
            logger.error(f"Invalid JWKS format from {self.jwks_url}: {e}")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Invalid JWKS format from authentication service",
            )

    def _validate_jwt(self, token_string: str, keyset: KeySet) -> dict:
        """Validate JWT and return claims dict.

        Args:
            token_string: Raw JWT string
            keyset: KeySet to use for validation

        Returns:
            Validated claims dictionary

        Raises:
            HTTPException: 401 if JWT is invalid, expired, bad signature, or claims fail
        """
        try:
            token = jwt.decode(token_string, keyset)
            self.claims_registry.validate(token.claims)
            return token.claims
        except JoseError as e:
            logger.info(f"JWT validation failed: {e}")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token",
            )


@define(slots=False)
class PikoJWTAuthenticator(BaseJWTAuthenticator):
    """JWT authenticator for Piko tunnel authentication.

    Validates Piko-issued JWTs using in-memory JWKS and returns Route objects.
    """

    UOW: BaseUOW
    task_proxy: TaskProxy
    jwks: KeySet

    def __hash__(self):
        return hash(self.__class__.__name__)

    def get_jwks(self) -> KeySet:
        """Get JWKS - always use in-memory jwks for Piko.

        Piko JWTs are validated against Route Registry's own keys,
        so there's no remote fetch needed.
        """
        return self.jwks

    async def __call__(self, x_jwt: Annotated[str, Header()]) -> Route:
        """Performs JWT validation and returns Route.

        Args:
            x_jwt: Piko JWT from header

        Returns:
            Authenticated Route object

        Raises:
            HTTPException: If authentication fails
        """
        keyset = self.get_jwks()
        claims = self._validate_jwt(x_jwt, keyset)

        with self.UOW() as uow:
            route = uow.route_repo.get(claims["sub"])
            if not route:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

            if route.verification_status is not VerificationStatus.VERIFIED:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Cannot rotate jwt for unverified route",
                )

        return route


@define(slots=False)
class UserJWTAuthenticator(BaseJWTAuthenticator, BaseUserAuthDependency):
    """JWT authenticator that returns User objects.

    Validates Token Service JWTs and transforms claims into User domain objects by
    looking up the user in the database via the 'sub' claim.

    Compatible with BaseUserAuthDependency for use in AuthenticatorFactory.

    Can use either remote JWKS (via get_jwks) or in-memory JWKS (via jwks parameter).
    In-memory JWKS avoids deadlock when validating self-issued tokens.

    The JWT is read from the request header named by `header` in the config.
    """

    UOW: BaseUOW
    jwks: KeySet = field(default=None, kw_only=True)
    header: str = field(kw_only=True)

    @header.default
    def _header(self):
        return self.config.get("header", "x-token")

    def __attrs_post_init__(self):
        """Validate configuration at startup."""
        if self.jwks is None:
            if not self.jwks_url:
                raise ValueError(
                    "UserJWTAuthenticator requires 'jwks_url' in config when not using in-memory jwks. "
                    "Set auth.user_jwt.jwks_url in settings."
                )
            # Call parent's post_init to set up caching
            super().__attrs_post_init__()

    def __hash__(self):
        return hash(self.__class__.__name__)

    def get_jwks(self) -> KeySet:
        """Get JWKS - use in-memory jwks if provided, otherwise fetch remotely.

        When validating self-issued tokens, pass jwks to avoid deadlock
        in single-worker deployments (service can't respond to its own
        HTTP request while blocked waiting).
        """
        if self.jwks is not None:
            logger.info("Using in-memory jwks")
            return self.jwks
        logger.info("Fetching jwks from remote")
        return super().get_jwks()

    async def __call__(self, request: Request = None) -> User:
        """Performs JWT authentication and returns User.

        Args:
            request: FastAPI Request object (passed by TokenOrFallbackAuthenticator)
                     or injected by FastAPI when used directly with Depends()

        Returns:
            Authenticated User object

        Raises:
            HTTPException: If authentication fails (401)
        """
        # Extract JWT from header
        # TokenOrFallbackAuthenticator passes Request; FastAPI injects it via Depends()
        if request is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing authentication request",
            )

        token = request.headers.get(self.header)
        if not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Missing JWT in {self.header} header",
            )

        keyset = self.get_jwks()
        claims = self._validate_jwt(token, keyset)

        with self.UOW() as uow:
            # Look up user by sub claim
            try:
                return uow.entity_repo.get_user(claims["sub"])
            except NotFound:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

    def setup(self, app: FastAPI) -> None:
        """No setup needed for JWT auth (no middleware or routes required)."""
        pass


@define(slots=False)
class SessionJWTAuthenticator(UserJWTAuthenticator):
    """UserJWTAuthenticator that only accepts JWTs issued for a login session.

    Use for operations an access token must not perform, such as managing admin
    tokens. JWTs without an `auth_type` claim are refused.
    """

    def __hash__(self):
        return hash(self.__class__.__name__)

    def _validate_jwt(self, token_string: str, keyset: KeySet) -> dict:
        claims = super()._validate_jwt(token_string, keyset)
        if claims.get("auth_type") != AuthType.SESSION:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This operation requires a login session",
            )
        return claims


def extract_uid(jwks: dict, bearer_jwt: str) -> str:
    claims_registry = jwt.JWTClaimsRegistry(
        sub={"essential": True},
        leeway=1,
    )
    token = jwt.decode(bearer_jwt, KeySet.import_key_set(jwks))
    claims_registry.validate(token.claims)
    return token.claims["sub"]


@define
class TokenServiceAuthenticator:
    config: dict
    UOW: BaseUOW
    url: str = field()
    api_version: str = field()
    api_url: str = field()

    @url.default
    def _url(self):
        return self.config["host"]

    @api_version.default
    def _api_version(self):
        return self.config.get("api_version", "latest")

    @api_url.default
    def _api_url(self):
        return f"{self.url}/api/{self.api_version}"

    def __hash__(self):
        return hash(self.__class__.__name__)

    async def __call__(self, x_token: Annotated[str, Header()]) -> User:
        """Performs token authentication against Token Service."""

        # TODO: cache
        resp = requests.get(f"{self.url}/.well-known/jwks.json")
        jwks = resp.json()

        headers = {"X-Token": x_token}

        resp = requests.get(f"{self.api_url}/token/jwt", headers=headers)

        if resp.status_code == 401:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token"
            )

        try:
            resp.raise_for_status()
            uid = extract_uid(jwks, resp.json()["jwt"])
        except (
            HTTPError,
            InvalidJSONError,
            KeyError,
            JoseError,
        ):
            # TODO: log specific error here
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed validating token",
            )

        try:
            with self.UOW() as uow:
                return uow.entity_repo.get_user(uid)
        except NotFound:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)


@define
class AuthenticatorFactory:
    """Factory for creating Authenticators."""

    authenticators: dict = field()

    @authenticators.default
    def _authenticators(self):
        return {
            "base_auth": BaseUserAuthDependency,
            "authlib_oidc": AuthLibOIDCAuthenticator,
            "local_dev": LocalDevAuthenticator,
            "user_jwt": UserJWTAuthenticator,  # Matches auth.user_jwt config section
        }

    def make_authenticator(self, uow, config):
        """Initialize authenticator by name."""
        authenticator = config["auth_name"]
        return self.authenticators[authenticator](UOW=uow, config=config[authenticator])


@define
class AuthLibOIDCAuthenticator(BaseUserAuthDependency):
    UOW: BaseUOW
    config: dict
    oauth_client: StarletteOAuth2App = field()
    url: str = field()
    redirect_uri: str = field()

    def __hash__(self):
        return hash(self.__class__.__name__)

    @oauth_client.default
    def _oauth_client(self):
        oauth = OAuth()
        oauth.register(
            name=self.config["strategy_name"],
            client_id=self.config["client_id"],
            client_secret=self.config["client_secret"],
            server_metadata_url=self.config["discovery_url"],
            client_kwargs=self.config.get(
                "client_kwargs",
                {"scope": "openid email profile"},
            ),
        )
        return oauth.create_client(self.config["strategy_name"])

    @url.default
    def _url(self):
        return self.config["url"]

    @redirect_uri.default
    def _redirect_uri(self):
        return f"{self.url}{self.config['redirect_uri']}"

    async def __call__(self, request: Request) -> User:
        session_user = request.session.get("user")
        x_target = request.headers.get("X-Target", "")
        next_url = ""
        if x_target:
            next_url = x_target
        else:
            path = request.scope["route"].path
            next_url = f"{self.url}{path}"

        if not session_user:
            raise HTTPException(
                status_code=status.HTTP_307_TEMPORARY_REDIRECT,
                headers={"Location": f"{self.url}/auth/login?next={next_url}"},
            )
        try:
            with self.UOW() as uow:
                return uow.entity_repo.get_user(session_user["sub"])
        except NotFound:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

    def make_router(self) -> APIRouter:
        router = APIRouter(
            prefix="/auth",
            tags=["auth"],
        )

        @router.get("/login")
        async def login(request: Request):
            next_url = request.query_params.get("next", "/")
            # Store "next" in the session so it's available after the callback
            request.session["next"] = unquote(next_url)
            return await self.oauth_client.authorize_redirect(
                request, self.redirect_uri
            )

        @router.get("/callback", status_code=status.HTTP_200_OK)
        async def auth_callback(request: Request):
            token = await self.oauth_client.authorize_access_token(request)
            user_info = token["userinfo"]
            request.session["user"] = dict(user_info)
            next_url = request.session.pop("next", "/")
            return RedirectResponse(url=next_url)

        return router

    def setup(self, app: FastAPI) -> None:
        # only OIDC needs session-based state
        session_config = self.config.get("session_config", {})
        if session_config:
            app.add_middleware(SessionMiddleware, **session_config)

        auth_router = self.make_router()
        if auth_router:
            app.include_router(auth_router)


@define
class LocalDevAuthenticator(BaseUserAuthDependency):
    """Authenticates every request as the local machine user.

    FOR LOCAL DEVELOPMENT ONLY. This performs no authentication whatsoever --
    it presents no credential requirement and hands back a user record. It
    exists because the shipped default (``base_auth``) cannot authenticate at
    all, which leaves every user-auth endpoint unreachable on a dev box.

    The user must already exist; seed it with::

        wormhole_route_registry seed-dev-user
    """

    UOW: BaseUOW
    config: dict
    uid: str = field()

    def __hash__(self):
        return hash(self.__class__.__name__)

    @uid.default
    def _uid(self):
        return self.config.get("uid") or get_local_username()

    async def __call__(self, request: Request = None) -> User:
        """Return the configured local user, ignoring all request state.

        ``request`` is accepted only to match the calling convention of the
        other user authenticators (notably ``TokenOrFallbackAuthenticator``,
        which passes one through). FastAPI injects ``Request`` itself, so no
        header, cookie or query parameter is ever required of the caller.
        """

        with self.UOW() as uow:
            try:
                return uow.entity_repo.get_user(self.uid)
            except NotFound:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=(
                        f"Local dev user {self.uid!r} is not seeded. "
                        f"Run: wormhole_route_registry seed-dev-user"
                    ),
                )

    def setup(self, app: FastAPI) -> None:
        logger.warning(
            f"AUTH IS DISABLED: every request authenticates as {self.uid!r} via "
            "LocalDevAuthenticator. Never enable auth_name='local_dev' "
            "outside local development."
        )


def is_jwt(value: str) -> bool:
    """Tell a JWT (three segments) from an access token (`id.secret`)."""
    return value.count(".") == 2


@define
class TokenOrFallbackAuthenticator:
    """Sends access tokens to Token Service and everything else to the fallback.

    X-Token may carry either an access token or, from Holepunch, a JWT.
    """

    token_auth: TokenServiceAuthenticator
    fallback_auth: BaseUserAuthDependency

    def __hash__(self):
        return hash(self.__class__.__name__)

    async def __call__(self, request: Request) -> User:
        x_token = request.headers.get("X-Token", "")

        if x_token and not is_jwt(x_token):
            return await self.token_auth(x_token)

        return await self.fallback_auth(request)

    def setup(self, app: FastAPI):
        self.fallback_auth.setup(app)


def require_admin(user_auth: BaseUserAuthDependency) -> User:
    @wraps(user_auth)
    async def wrapper(*args, **kwargs) -> User:
        user = await user_auth(*args, **kwargs)
        if not user.is_admin:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN)
        return user

    return wrapper


def require_admin_identity_role(admin_token_auth: AdminTokenAuthenticator):
    @wraps(admin_token_auth)
    async def wrapper(*args, **kwargs):
        admin_token = await admin_token_auth(*args, **kwargs)
        if admin_token.role not in (AdminRole.IDENTITY, AdminRole.ANY):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN)

    return wrapper


def require_admin_observer_role(admin_token_auth: AdminTokenAuthenticator):
    @wraps(admin_token_auth)
    async def wrapper(*args, **kwargs):
        admin_token = await admin_token_auth(*args, **kwargs)
        if admin_token.role not in (AdminRole.OBSERVER, AdminRole.ANY):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN)

    return wrapper


def require_admin_domain_role(admin_token_auth: AdminTokenAuthenticator):
    @wraps(admin_token_auth)
    async def wrapper(*args, **kwargs):
        admin_token = await admin_token_auth(*args, **kwargs)
        if admin_token.role not in (AdminRole.DOMAIN, AdminRole.ANY):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN)

    return wrapper
