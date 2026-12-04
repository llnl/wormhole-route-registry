from fastapi import APIRouter, Depends
from typing import Annotated

from ..celery import TaskProxy
from ..dependencies import PikoJWTAuthenticator
from ..models import JWTConfig, Status
from ..services import create_piko_jwt


def make_router(
    jwt_auth: PikoJWTAuthenticator,
    task_proxy: TaskProxy,
    url_config: dict,
    jwt_config: JWTConfig,
):
    router = APIRouter(prefix="/jwt")
    authz_path = url_config["authorization_path"]

    @router.post("")
    async def _jwt(route: Annotated[str, Depends(jwt_auth)]) -> dict:
        if route.status is Status.DOWN:
            task_proxy.update_route.delay(route.id, authz_path)

        return {"jwt": create_piko_jwt(route, jwt_config)}

    return router
