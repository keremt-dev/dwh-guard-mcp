"""Danışman çalışma alanı: keşif, profil, SQL kontrolü ve bulgular için web arayüzü.

MCP sunucusunun sürecinde, aynı adreste çalışır (`/mcp` dışındaki yollar) ve danışmanın MCP token'ıyla açılır. Varsayılan
kapalıdır (`workspace.enabled`).

  * Kendi SQL'i ya da veri yolu YOKTUR: her istek `server.py`'deki araç işlevini çağırır. Risk kısıtlaması, SQL Guard,
    maskeleme, şema yetkisi ve denetim kaydı ajanla birebir aynıdır; kayıtta yalnızca `source: "web"` farklıdır.
  * Risk penceresi danışman etiketine göredir: web ve ajan kullanımı aynı pencereyi paylaşır.
  * Tarayıcıya giden her yanıt, hatalar dahil, bir kez daha maskelenir; beklenmeyen hatanın metni gösterilmez.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any

import anyio.to_thread

from .access import Access, AccessTable
from .audit import AuditLog, acting_as
from .config import Config
from .dq_report import findings_csv, findings_markdown
from .masking import mask_value
from .web import SecurityHeaders, StaticFile, WebAuth, expired_note, read_body

STATIC_DIR = Path(__file__).resolve().parent / "workspace_static"
PAGES = ("/", "/kesif", "/bulgular")
_MAX_BODY = 256 * 1024
_MAX_TEXT = 200_000
NO_CONNECTION = ("find_dq_pattern",)          # çoklu kurulumda da bağlantı almaz (bkz. connections.py)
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


def parse_args(tool: str, body: bytes | None, multi: bool = False) -> dict[str, Any]:
    """İstek gövdesindeki alanlar; beklenmeyen biçimde ValueError. Mesaj gelen değeri tekrarlamaz."""
    if body is None:
        raise ValueError("İstek çok büyük.")
    try:
        raw = json.loads(body or b"{}")
    except (ValueError, RecursionError):
        raise ValueError("İstek JSON olmalı.") from None
    spec = {**TOOLS[tool], **({"connection": str} if multi and tool not in NO_CONNECTION else {})}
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


def build_workspace_app(cfg: Config, toolset, audit: AuditLog, access: AccessTable):
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route

    tools = {**toolset.mcp, **toolset.web}
    multi = toolset.connections is not None
    index = StaticFile(STATIC_DIR / "index.html")

    async def invoke(request: Request, tool: str, args: dict[str, Any]) -> tuple[dict, int]:
        """Aracı danışmanın kimliğiyle çalıştırır: (maskeli sonuç, HTTP durumu)."""
        start = time.perf_counter()
        with acting_as(request.scope["state"]["user"], "web"):
            try:
                out = await anyio.to_thread.run_sync(partial(tools[tool], **args))   # bağlam iş parçacığına kopyalanır
            except Exception as e:                   # araç hataları call() içinde yakalanır; bu, beklenmeyen durumdur
                audit.write("web_error", tool=tool, error=type(e).__name__)
                return {"hata": "Beklenmeyen bir hata oluştu. Ayrıntı sunucunun denetim kaydındadır."}, 500
        out = {**mask_value(out)[0], "sure_ms": round((time.perf_counter() - start) * 1000, 1)}
        return out, 200

    async def page(request: Request) -> Response:
        return index

    async def api_me(request: Request) -> Response:
        user: Access = request.scope["state"]["user"]
        with acting_as(user, "web"):
            if multi:
                connections = toolset.connections()
            else:
                schemas, default = toolset.allowed_schemas(), cfg.default_schema
                visible = default if default and (schemas is None or default.lower() in schemas) else None
                connections = [{"ad": None, "semalar": schemas, "varsayilan_sema": visible}]
        return JSONResponse(mask_value({
            "kullanici": user.label, "bitis": user.expires.isoformat() if user.expires else None, "baglantilar": connections,
            "k": cfg.k_anonymity, "en_cok_farkli_deger": cfg.max_distinct_for_distribution})[0])

    async def api_tool(request: Request) -> Response:
        tool = request.path_params["tool"]
        if tool not in TOOLS:
            return JSONResponse({"hata": "Böyle bir araç yok."}, status_code=404)
        if not request.headers.get("content-type", "").lower().startswith("application/json"):
            return JSONResponse({"hata": "application/json gerekli."}, status_code=415)
        try:
            args = parse_args(tool, await read_body(request.receive, _MAX_BODY), multi)
        except ValueError as e:
            return JSONResponse({"hata": str(e)}, status_code=400)
        out, status = await invoke(request, tool, args)
        return JSONResponse(out, status_code=status)

    async def findings(request: Request) -> tuple[dict, int]:
        q = request.query_params
        args = {"query": (q.get("q") or "")[:200], "trend": (q.get("trend") or "")[:20]}
        if multi:
            args["connection"] = (q.get("connection") or "")[:100]
        return await invoke(request, "findings_history", args)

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
        user: Access = request.scope["state"]["user"]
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

    auth = WebAuth(app, access.lookup, audit, cookie="dwh_guard_calisma", event="web", pages=PAGES,
                   rate_limit=cfg.auth_rate_limit, rate_window_s=cfg.auth_rate_window_s, label=lambda u: u.label,
                   still_valid=access.current, note=partial(expired_note, access))
    return SecurityHeaders(auth, allowed_hosts=cfg.allowed_hosts)
