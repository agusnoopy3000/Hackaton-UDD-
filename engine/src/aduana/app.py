"""App FastAPI: /mcp (gateway MCP), /v1/execute (REST/hooks) y /v1/admin/* (API del panel)."""
from __future__ import annotations

import asyncio
import contextlib
import hmac
import json

from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse

from .auth import SESSION_TTL_S, Auth, AuthError, Principal
from .config import Settings
from .core import Aduana
from .gateway_mcp import McpAuth, build_mcp
from .schemas import DecideRequest, EnrollConfirmRequest, ExecuteRequest, LoginRequest, StartRequest


def create_app(settings: Settings | None = None) -> FastAPI:
    aduana = Aduana(settings)
    _, manager = build_mcp(aduana)

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI):
        async with manager.run():
            yield

    app = FastAPI(title="Aduana para Agentes", version="0.1.0", lifespan=lifespan)
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://localhost:3000"],
                       allow_methods=["*"], allow_headers=["*"])
    app.state.aduana = aduana
    auth = Auth(aduana.store, aduana.s.data_dir, aduana.s.policy_dir / "users.yaml", aduana.s.demo)
    app.state.auth = auth
    COOKIE = "aduana_session"
    app.mount("/mcp", McpAuth(aduana, manager))  # cliente: http://localhost:8000/mcp/

    def agent_from_header(authorization: str | None = Header(default=None)):
        token = authorization[7:] if authorization and authorization.lower().startswith("bearer ") else None
        agent = aduana.registry.authenticate(token)
        if agent is None:
            raise HTTPException(401, "Token de aduana invalido o ausente")
        return agent

    SERVICE = Principal("servicio", "Credencial de servicio", "admin")

    def principal(request: Request, x_admin_token: str | None = Header(default=None),
                  sid: str | None = Cookie(default=None, alias=COOKIE)) -> Principal:
        """Persona con sesion (cookie) o credencial de servicio (scripts/CI) con X-Admin-Token."""
        if x_admin_token and hmac.compare_digest(x_admin_token, aduana.s.admin_token):
            return SERVICE
        p = auth.from_session(sid)
        if p is None:
            raise HTTPException(401, "Inicia sesion")
        if request.method not in ("GET", "HEAD") and request.headers.get("x-requested-with") != "aduana":
            raise HTTPException(403, "Falta el encabezado X-Requested-With")  # defensa CSRF adicional a SameSite
        return p

    def need(role: str):
        def dep(p: Principal = Depends(principal)) -> Principal:
            if not p.can(role):
                raise HTTPException(403, f"Requiere rol {role}")
            return p
        return dep

    viewer, approver, admin_role = need("viewer"), need("approver"), need("admin")

    def ip_of(request: Request) -> str:
        return request.client.host if request.client else "?"

    def _auth_err(exc: AuthError):
        raise HTTPException(exc.status, str(exc))

    def _set_cookie(response: Response, sid: str) -> None:
        response.set_cookie(COOKIE, sid, httponly=True, samesite="strict", max_age=SESSION_TTL_S, path="/")

    # --- autenticacion de personas (sin contrasenas) ---
    @app.post("/v1/auth/start")
    def auth_start(body: StartRequest, request: Request):
        origin = request.headers.get("origin") or str(request.base_url).rstrip("/")
        try:
            return auth.start(body.email, ip_of(request), origin)
        except AuthError as exc:
            _auth_err(exc)

    @app.get("/v1/auth/enroll")
    def auth_enroll(token: str):
        try:
            return auth.enroll_info(token)
        except AuthError as exc:
            _auth_err(exc)

    @app.post("/v1/auth/enroll/confirm")
    def auth_enroll_confirm(body: EnrollConfirmRequest, request: Request, response: Response):
        try:
            p, sid = auth.enroll_confirm(body.token, body.code, ip_of(request))
        except AuthError as exc:
            _auth_err(exc)
        _set_cookie(response, sid)
        return {"email": p.email, "name": p.name, "role": p.role}

    @app.post("/v1/auth/login")
    def auth_login(body: LoginRequest, request: Request, response: Response):
        try:
            p, sid = auth.login(body.email, body.code, ip_of(request))
        except AuthError as exc:
            _auth_err(exc)
        _set_cookie(response, sid)
        return {"email": p.email, "name": p.name, "role": p.role}

    @app.get("/v1/auth/me")
    def auth_me(p: Principal = Depends(principal)):
        return {"email": p.email, "name": p.name, "role": p.role}

    @app.post("/v1/auth/logout")
    def auth_logout(response: Response, sid: str | None = Cookie(default=None, alias=COOKIE)):
        auth.logout(sid)
        response.delete_cookie(COOKIE, path="/")
        return {"ok": True}

    @app.get("/v1/dev/inbox")
    def dev_inbox():
        if not aduana.s.demo:
            raise HTTPException(404, "No disponible")
        return auth.inbox[:5]

    @app.post("/v1/admin/users/{email}/reset-enrollment", dependencies=[Depends(admin_role)])
    def reset_enrollment(email: str):
        try:
            auth.reset_enrollment(email)
        except KeyError:
            raise HTTPException(404, "Usuario no encontrado")
        return {"email": email, "reset": True}

    @app.get("/health")
    def health():
        return {"ok": True, "offline": aduana.s.offline, "demo": aduana.s.demo}

    @app.post("/v1/execute")
    async def execute(req: ExecuteRequest, agent=Depends(agent_from_header)):
        return (await aduana.execute(agent, req.tool, req.args, req.wait)).as_dict()

    # --- API del panel ---
    @app.get("/v1/admin/overview", dependencies=[Depends(viewer)])
    def overview():
        return aduana.overview()

    @app.get("/v1/admin/events", dependencies=[Depends(viewer)])
    def events(since: int = 0, limit: int = 200):
        return aduana.store.events(since, limit)

    @app.get("/v1/admin/stream", dependencies=[Depends(viewer)])
    async def stream(since: int = 0):
        async def gen():
            last = since
            while True:
                for e in aduana.store.events(last, 100):
                    last = max(last, e.get("seq", last))
                    yield f"data: {json.dumps(e, ensure_ascii=False)}\n\n"
                await asyncio.sleep(0.5)
        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/v1/admin/approvals", dependencies=[Depends(viewer)])
    def approvals(estado: str | None = None):
        return aduana.store.approvals(estado)

    @app.post("/v1/admin/approvals/{aid}/decide")
    async def decide(aid: str, body: DecideRequest, request: Request, p: Principal = Depends(approver)):
        if p is SERVICE:
            who = body.approver or "servicio"
        else:  # persona: nombre tomado de la sesion; APROBAR exige codigo TOTP fresco (rechazar es el lado seguro)
            if body.decision == "approve":
                try:
                    auth.step_up(p, body.code or "", ip_of(request))
                except AuthError as exc:
                    _auth_err(exc)
            who = f"{p.name} <{p.email}>"
        try:
            return (await aduana.decide(aid, body.decision, who)).as_dict()
        except KeyError:
            raise HTTPException(404, "Aprobacion no encontrada")

    @app.post("/v1/admin/agents/{agent_id}/revoke", dependencies=[Depends(admin_role)])
    def revoke(agent_id: str):
        if agent_id not in aduana.registry.agents:
            raise HTTPException(404, "Agente no encontrado")
        aduana.store.revoke(agent_id)
        return {"agent": agent_id, "revoked": True}

    @app.post("/v1/admin/agents/{agent_id}/restore", dependencies=[Depends(admin_role)])
    def restore(agent_id: str):
        aduana.store.restore(agent_id)
        return {"agent": agent_id, "revoked": False}

    @app.get("/v1/admin/integrity", dependencies=[Depends(viewer)])
    def integrity():
        return aduana.integrity()

    @app.get("/v1/admin/evidence", dependencies=[Depends(viewer)])
    def evidence():
        return aduana.evidence()

    def demo_only():
        if not aduana.s.demo:
            raise HTTPException(403, "Solo disponible con ADUANA_DEMO=1")

    @app.post("/v1/admin/demo/reset", dependencies=[Depends(admin_role), Depends(demo_only)])
    def demo_reset():
        auth.clear_limits()
        return aduana.reset_demo()

    @app.post("/v1/admin/demo/tamper", dependencies=[Depends(admin_role), Depends(demo_only)])
    def demo_tamper():
        try:
            return aduana.tamper()
        except ValueError as exc:
            raise HTTPException(409, str(exc))

    @app.post("/v1/admin/demo/restore", dependencies=[Depends(admin_role), Depends(demo_only)])
    def demo_restore():
        return aduana.restore()

    return app




def main() -> None:
    import uvicorn
    app = create_app()
    s = app.state.aduana.s
    print(f"\n  Aduana lista en http://127.0.0.1:8000  (MCP: /mcp)\n  Credencial de servicio (scripts/CI, header X-Admin-Token) {'(generada)' if s.admin_token_generated else '(de .env)'}: {s.admin_token}\n"
          "  Panel: inicio de sesion con correo + codigo TOTP (policies/users.yaml).\n")
    uvicorn.run(app, host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()
