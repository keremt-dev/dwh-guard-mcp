"""Danışman çalışma alanı: keşif, profil, SQL kontrolü ve bulgular için web arayüzü.

MCP sunucusunun sürecinde, aynı adreste çalışır (`/mcp` dışındaki yollar) ve danışmanın MCP token'ıyla açılır. Varsayılan
kapalıdır (`workspace.enabled`).

  * Kendi SQL'i ya da veri yolu YOKTUR: her istek `server.py`'deki araç işlevini çağırır. Risk kısıtlaması, SQL Guard,
    maskeleme, şema yetkisi ve denetim kaydı ajanla birebir aynıdır; kayıtta yalnızca `source: "web"` farklıdır.
  * Risk penceresi danışman etiketine göredir: web ve ajan kullanımı aynı pencereyi paylaşır.
  * Tarayıcıya giden her yanıt, hatalar dahil, bir kez daha maskelenir; beklenmeyen hatanın metni gösterilmez.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any

import anyio.to_thread

from .audit import CLIENT, CLIENT_SCHEMAS, SOURCE, AuditLog
from .config import Config
from .dq_report import findings_csv, findings_markdown
from .masking import mask_value
from .web import SecurityHeaders, StaticFile, WebAuth, match_token, read_body

STATIC_DIR = Path(__file__).resolve().parent / "workspace_static"
PAGES = ("/", "/kesif", "/bulgular")
_MAX_BODY = 256 * 1024
_MAX_TEXT = 200_000
# Tarayıcının çağırabildiği araçlar ve alanları. Burada olmayan araç ya da alan reddedilir.
TOOLS: dict[str, dict[str, type]] = {
    "list_schemas": {},
    "browse_tables": {"schema": str, "contains": str},
    "describe_table": {"schema": str, "table": str},
    "get_view_definition": {"schema": str, "view": str},
    "profile_table": {"schema": str, "table": str},
    "profile_column": {"schema": str, "table": str, "column": str},
    "value_distribution": {"schema": str, "table": str, "column": str, "top_n": int},
    "run_check": {"sql": str, "purpose": str, "record_as": str},
    "validate_sql": {"sql": str},
    "find_dq_pattern": {"query": str, "top_k": int},
}
REQUIRED = {"describe_table": ("table",), "get_view_definition": ("view",), "profile_table": ("table",),
            "profile_column": ("table", "column"), "value_distribution": ("table", "column"),
            "run_check": ("sql",), "validate_sql": ("sql",), "find_dq_pattern": ("query",)}


@dataclass(frozen=True)
class Consultant:
    label: str
    schemas: tuple[str, ...] | None        # None = token'da şema kısıtı yok
    token_id: str                          # token'ın özeti; oturum bellekte token'ın kendisini tutmaz


def _token_id(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def parse_args(tool: str, body: bytes | None) -> dict[str, Any]:
    """İstek gövdesindeki alanlar; beklenmeyen biçimde ValueError. Mesaj gelen değeri tekrarlamaz."""
    if body is None:
        raise ValueError("İstek çok büyük.")
    try:
        raw = json.loads(body or b"{}")
    except (ValueError, RecursionError):
        raise ValueError("İstek JSON olmalı.") from None
    spec = TOOLS[tool]
    if not isinstance(raw, dict) or set(raw) - set(spec):
        raise ValueError(f"Bilinmeyen alan. İzinli alanlar: {', '.join(spec) or '(yok)'}.")
    args = {k: v for k, v in raw.items() if v is not None}
    for k, v in args.items():
        if not isinstance(v, spec[k]) or isinstance(v, bool) or (isinstance(v, str) and len(v) > _MAX_TEXT):
            raise ValueError(f"{k}: {'metin' if spec[k] is str else 'tam sayı'} olmalı.")
    missing = [k for k in REQUIRED.get(tool, ()) if not str(args.get(k, "")).strip()]
    if missing:
        raise ValueError(f"Boş bırakılamaz: {', '.join(missing)}.")
    return args


def build_workspace_app(cfg: Config, toolset, audit: AuditLog):
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route

    tools = {**toolset.mcp, **toolset.web}
    index = StaticFile(STATIC_DIR / "index.html")

    async def invoke(request: Request, tool: str, args: dict[str, Any]) -> tuple[dict, int]:
        """Aracı danışmanın kimliğiyle çalıştırır: (maskeli sonuç, HTTP durumu)."""
        user: Consultant = request.scope["state"]["user"]
        resets = [(var, var.set(value)) for var, value in (
            (CLIENT, user.label), (SOURCE, "web"),
            (CLIENT_SCHEMAS, None if user.schemas is None else list(user.schemas)))]
        start = time.perf_counter()
        try:
            out = await anyio.to_thread.run_sync(partial(tools[tool], **args))   # bağlam iş parçacığına kopyalanır
        except Exception as e:                       # araç hataları call() içinde yakalanır; bu, beklenmeyen durumdur
            audit.write("web_error", tool=tool, error=type(e).__name__)
            return {"hata": "Beklenmeyen bir hata oluştu. Ayrıntı sunucunun denetim kaydındadır."}, 500
        finally:
            for var, token in resets:
                var.reset(token)
        out = {**mask_value(out)[0], "sure_ms": round((time.perf_counter() - start) * 1000, 1)}
        return out, 200

    async def page(request: Request) -> Response:
        return index

    async def api_me(request: Request) -> Response:
        user: Consultant = request.scope["state"]["user"]
        reset = CLIENT_SCHEMAS.set(None if user.schemas is None else list(user.schemas))
        try:
            schemas = toolset.allowed_schemas()
        finally:
            CLIENT_SCHEMAS.reset(reset)
        return JSONResponse(mask_value({
            "kullanici": user.label, "semalar": schemas, "varsayilan_sema": cfg.default_schema, "k": cfg.k_anonymity,
            "en_cok_farkli_deger": cfg.max_distinct_for_distribution})[0])

    async def api_tool(request: Request) -> Response:
        tool = request.path_params["tool"]
        if tool not in TOOLS:
            return JSONResponse({"hata": "Böyle bir araç yok."}, status_code=404)
        if not request.headers.get("content-type", "").lower().startswith("application/json"):
            return JSONResponse({"hata": "application/json gerekli."}, status_code=415)
        try:
            args = parse_args(tool, await read_body(request.receive, _MAX_BODY))
        except ValueError as e:
            return JSONResponse({"hata": str(e)}, status_code=400)
        out, status = await invoke(request, tool, args)
        return JSONResponse(out, status_code=status)

    async def findings(request: Request) -> tuple[dict, int]:
        q = request.query_params
        return await invoke(request, "findings_history",
                            {"query": (q.get("q") or "")[:200], "trend": (q.get("trend") or "")[:20]})

    async def api_findings(request: Request) -> Response:
        out, status = await findings(request)
        return JSONResponse(out, status_code=status)

    async def api_findings_export(request: Request) -> Response:
        fmt = request.query_params.get("format", "csv")
        if fmt not in ("csv", "md"):
            return JSONResponse({"hata": "format csv ya da md olmalı"}, status_code=400)
        view, status = await findings(request)
        if status != 200 or "bulgular" not in view:
            return JSONResponse(view, status_code=status if status != 200 else 409)
        user: Consultant = request.scope["state"]["user"]
        body = findings_csv(view) if fmt == "csv" else findings_markdown(view, viewer=user.label)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
        return Response(body.encode("utf-8"), headers={
            "content-type": {"csv": "text/csv", "md": "text/markdown"}[fmt] + "; charset=utf-8",
            "content-disposition": f'attachment; filename="dwh-guard-bulgular-{stamp}.{fmt}"'})

    app = Starlette(routes=[
        *[Route(p, page) for p in PAGES],
        Route("/calisma.js", StaticFile(STATIC_DIR / "calisma.js"), methods=["GET"]),
        Route("/api/me", api_me),
        Route("/api/arac/{tool}", api_tool, methods=["POST"]),
        Route("/api/findings", api_findings),
        Route("/api/findings/export", api_findings_export),
    ])

    def verify(token: str) -> Consultant | None:
        tok = match_token(cfg.tokens, token)
        if tok is None:
            return None
        schemas = cfg.token_schemas.get(tok)
        return Consultant(cfg.tokens[tok], None if schemas is None else tuple(schemas), _token_id(tok))

    auth = WebAuth(app, verify, audit, cookie="dwh_guard_calisma", event="web", pages=PAGES,
                   rate_limit=cfg.auth_rate_limit, rate_window_s=cfg.auth_rate_window_s, label=lambda u: u.label,
                   still_valid=lambda u: any(_token_id(t) == u.token_id for t in cfg.tokens))
    return SecurityHeaders(auth, allowed_hosts=cfg.allowed_hosts)
