"""The Teams messaging endpoint: POST /teams/{bot_key}/messages.

Order of checks (nothing is acted on until every one passes):
 1 size and JSON shape   2 the bot_key is a registered customer bot   3 the bearer token is a valid
 Bot Framework token for THIS bot and THIS serviceUrl   4 the chat comes from the customer's own
 Entra tenant   5 the serviceUrl is an allowed Teams host   6 the activity was not already handled.
Responses to failures are generic; details are never echoed. Identity comes from the verified
activity plus the platform's roster (email), never from message text.
"""
import json
import logging
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from it_bot_core import crypto
from it_bot_core.bot import Bot
from it_bot_core.errors import (
    BackendError,
    BackendUnavailable,
    GatewayError,
    WorkspaceNotRegistered,
)
from it_bot_core.message import MessageRef, msg

from it_teams_bot.auth import AuthFailed, TokenVerifier
from it_teams_bot.backend import BotConfig, TeamsBackend
from it_teams_bot.cards import md_escape, strip_mentions
from it_teams_bot.connector import ConnectorClient, TokenProvider
from it_teams_bot.gateway import TeamsGateway
from it_teams_bot.service_urls import clean_service_url

log = logging.getLogger("teamsbot")
MAX_BODY = 262_144
DM_ONLY = "I only work in direct messages. Please message me one-to-one."
_CONV = re.compile(r"^[A-Za-z0-9:._@\-+=]{1,256}$")
_AAD_OBJ = re.compile(r"^[A-Za-z0-9\-]{1,64}$")


def default_connector(cfg: BotConfig) -> ConnectorClient:
    return ConnectorClient(TokenProvider(cfg.app_id, cfg.app_secret, cfg.aad_tenant_id))


class Registry:
    """Per-customer bot config and connector, cached briefly so secret rotation is picked up."""

    def __init__(self, backend: TeamsBackend, make_connector: Callable[[BotConfig], ConnectorClient]
                 = default_connector, ttl: float = 60.0, clock: Callable[[], float] = time.monotonic):
        self._backend, self._make, self._ttl, self._clock = backend, make_connector, ttl, clock
        self._cache: dict[str, tuple[float, BotConfig | None, ConnectorClient | None]] = {}
        self._lock = threading.Lock()

    def _load(self, bot_key: str):
        with self._lock:
            hit = self._cache.get(bot_key)
            if hit and self._clock() - hit[0] < self._ttl:
                return hit
            try:
                cfg = self._backend.bot_config(bot_key)
            except (WorkspaceNotRegistered, crypto.CryptoError):
                cfg = None
            conn = None
            if cfg is not None:
                old = hit[1] if hit else None
                conn = hit[2] if (hit and old == cfg) else self._make(cfg)   # same secret: keep tokens
            entry = (self._clock(), cfg, conn)
            self._cache[bot_key] = entry
            return entry

    def config(self, bot_key: str) -> BotConfig | None:
        return self._load(bot_key)[1]

    def connector(self, bot_key: str) -> ConnectorClient | None:
        return self._load(bot_key)[2]


class SeenActivities:
    """Teams retries on timeouts: handle each activity id once (per process, 10 minutes)."""

    def __init__(self, size: int = 5000, ttl: float = 600.0, clock: Callable[[], float] = time.monotonic):
        self._d: OrderedDict[str, float] = OrderedDict()
        self._size, self._ttl, self._clock = size, ttl, clock
        self._lock = threading.Lock()

    def first_time(self, key: str) -> bool:
        with self._lock:
            now = self._clock()
            while self._d and (len(self._d) > self._size or now - next(iter(self._d.values())) > self._ttl):
                self._d.popitem(last=False)
            if key in self._d:
                return False
            self._d[key] = now
            return True


def make_gateway_factory(backend: TeamsBackend, registry: Registry):
    """For proactive messages (approvals, status updates) sent from the notification poller."""
    def gateway_for(bot_key: str):
        conn = registry.connector(bot_key)
        if conn is None:
            raise WorkspaceNotRegistered(bot_key)
        return TeamsGateway(conn, backend, bot_key)
    return gateway_for


@dataclass
class Ctx:
    bot_key: str
    cfg: BotConfig
    service_url: str
    conversation_id: str
    from_id: str
    aad_object_id: str
    personal: bool
    gateway: TeamsGateway
    bot: Bot
    backend: TeamsBackend


def create_app(backend: TeamsBackend, verifier: TokenVerifier, registry: Registry,
               seen: SeenActivities | None = None) -> FastAPI:
    app = FastAPI(title="EsyIT Manage Teams bot", docs_url=None, redoc_url=None, openapi_url=None)
    seen = seen or SeenActivities()

    def respond(status: int, detail: str = "") -> JSONResponse:
        return JSONResponse({"detail": detail} if detail else {}, status_code=status)

    def process(bot_key: str, raw: bytes, authorization: str | None) -> JSONResponse:
        if len(raw) > MAX_BODY:
            return respond(413, "too large")
        try:
            activity = json.loads(raw)
        except ValueError:
            return respond(400, "bad request")
        if not isinstance(activity, dict) or not isinstance(activity.get("serviceUrl"), str):
            return respond(400, "bad request")
        try:
            cfg = registry.config(bot_key)
        except BackendUnavailable:
            return respond(503, "unavailable")
        if cfg is None:
            return respond(404, "not found")
        try:
            verifier.verify(authorization, cfg.app_id, activity["serviceUrl"])
        except AuthFailed as e:
            return respond(503 if e.code == "jwks_unavailable" else 401, "unauthorized")
        tenant = ((activity.get("channelData") or {}).get("tenant") or {}).get("id")
        if not isinstance(tenant, str) or tenant.lower() != cfg.aad_tenant_id:
            return respond(403, "forbidden")                      # not this customer's directory
        service_url = clean_service_url(activity["serviceUrl"])
        if service_url is None:
            return respond(403, "forbidden")
        aid = activity.get("id")
        if isinstance(aid, str) and not seen.first_time(f"{bot_key}:{aid}"):
            return respond(200)
        try:
            handle(bot_key, cfg, service_url, activity)
        except Exception as e:  # noqa: BLE001 - never fail the channel; log the class only
            log.warning("activity handling failed: %s", type(e).__name__)
        return respond(200)

    def build_ctx(bot_key, cfg, service_url, activity) -> Ctx | None:
        conv = activity.get("conversation") or {}
        sender = activity.get("from") or {}
        conversation_id, from_id = conv.get("id"), sender.get("id")
        if not (isinstance(conversation_id, str) and _CONV.match(conversation_id)
                and isinstance(from_id, str) and from_id):
            return None
        conn = registry.connector(bot_key)
        if conn is None:
            return None
        gw = TeamsGateway(conn, backend, bot_key, service_url, conversation_id)
        aad = sender.get("aadObjectId")
        return Ctx(bot_key, cfg, service_url, conversation_id, from_id,
                   aad if isinstance(aad, str) and _AAD_OBJ.match(aad) else "",
                   conv.get("conversationType") == "personal", gw, Bot(backend, lambda ws, g=gw: g),
                   backend)

    def remember_conversation(ctx: Ctx, user_id: str, aad: str) -> None:
        """Store where to reach this (verified) user so approvals can be sent to them first."""
        if not (ctx.personal and aad):
            return
        try:
            email = ctx.gateway.user_email(user_id)
            if email:
                ctx.backend.save_conversation(ctx.bot_key, email, aad, ctx.conversation_id,
                                              ctx.service_url)
        except (GatewayError, BackendError, BackendUnavailable):
            pass        # e.g. an unknown user: the reply below tells them, nothing is stored

    def handle(bot_key: str, cfg: BotConfig, service_url: str, activity: dict) -> None:
        kind = activity.get("type")
        ctx = build_ctx(bot_key, cfg, service_url, activity)
        if ctx is None:
            return
        if kind == "conversationUpdate":
            recipient = (activity.get("recipient") or {}).get("id")
            for member in activity.get("membersAdded") or []:
                if isinstance(member, dict) and member.get("id") and member.get("id") != recipient:
                    aad = member.get("aadObjectId")
                    remember_conversation(ctx, member["id"], aad if isinstance(aad, str) else "")
            return
        if kind != "message":
            return
        value = activity.get("value")
        if isinstance(value, dict) and value.get("it") == "decision":
            return handle_decision(ctx, activity, value)
        text = strip_mentions(str(activity.get("text") or ""))
        if not text:
            return
        if not ctx.personal:
            ctx.gateway.send(ctx.conversation_id, msg(DM_ONLY))
            return
        remember_conversation(ctx, ctx.from_id, ctx.aad_object_id)
        reply = ctx.bot.handle_text(ctx.bot_key, ctx.from_id, text)
        try:
            ctx.gateway.send(ctx.conversation_id, msg(reply))
        except GatewayError:
            log.warning("could not send a reply")

    def handle_decision(ctx: Ctx, activity: dict, value: dict) -> None:
        action_id, decision = value.get("action_id"), value.get("decision")
        reply_to, shown = activity.get("replyToId"), value.get("ctx")
        # `value` is supplied by the client: accept only exactly what our own card sends.
        if (type(action_id) is not int or not 1 <= action_id <= 2_147_483_647
                or decision not in ("approve", "reject")
                or not isinstance(reply_to, str) or not reply_to
                or not (shown is None or isinstance(shown, str))):
            return
        ref = MessageRef(ctx.conversation_id, reply_to, md_escape((shown or "")[:200]))
        ctx.bot.handle_decision(ctx.bot_key, ctx.from_id, action_id, decision == "approve", ref)

    @app.post("/teams/{bot_key}/messages")
    async def messages(bot_key: str, request: Request):
        raw = await request.body()
        return await run_in_threadpool(process, bot_key, raw, request.headers.get("authorization"))

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    return app
