"""The AI analyst's explanation of one stored alert (advisory, read-only for the alert)."""

import threading
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field, StringConstraints

from app.analyst.posture import build_snapshot
from app.analyst.service import AnalystReport, AnalystService, ChatReply
from app.api.alerts import alert_store
from app.auth.dependencies import require_user
from app.auth.store import User
from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.core.responses import Envelope, ok
from app.storage.alerts import StoredAlert

router = APIRouter(prefix="/api/v1", tags=["analyst"])

_STATE_KEY = "analyst_service"
_state_lock = threading.Lock()


def analyst_service(request: Request, settings: Settings) -> AnalystService:
    state = request.app.state
    service = getattr(state, _STATE_KEY, None)
    if service is None:
        with _state_lock:
            service = getattr(state, _STATE_KEY, None)
            if service is None:
                service = AnalystService(settings)
                setattr(state, _STATE_KEY, service)
    return service


def _alert(request: Request, settings: Settings, alert_id: int) -> StoredAlert:
    alert = alert_store(request, settings).get(alert_id)
    if alert is None:
        raise AppError("alert_not_found", "No alert with that id.", status_code=404)
    return alert


@router.get("/alerts/{alert_id}/analysis")
async def get_analysis(
    alert_id: int, request: Request, settings: Annotated[Settings, Depends(get_settings)]
) -> Envelope[AnalystReport]:
    """The analyst's explanation, generated on first view and cached until the alert's
    evidence or the configured provider changes. Every statement cites the alert fields
    and evidence keys it used."""
    alert = _alert(request, settings, alert_id)
    service = analyst_service(request, settings)
    return ok(await run_in_threadpool(service.report_for, alert))


@router.post("/alerts/{alert_id}/analysis/refresh", dependencies=[Depends(require_user)])
async def refresh_analysis(
    alert_id: int, request: Request, settings: Annotated[Settings, Depends(get_settings)]
) -> Envelope[AnalystReport]:
    """Regenerates the explanation, ignoring the cache (spends hosted-provider budget)."""
    alert = _alert(request, settings, alert_id)
    service = analyst_service(request, settings)
    return ok(await run_in_threadpool(lambda: service.report_for(alert, refresh=True)))


MAX_QUESTION_CHARS = 500
MAX_TURN_CHARS = 4000


class ChatTurn(BaseModel):
    role: Literal["user", "assistant"]
    text: Annotated[str, StringConstraints(max_length=MAX_TURN_CHARS)]


class ChatRequest(BaseModel):
    question: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_QUESTION_CHARS)
    ]
    # Earlier turns of this conversation, oldest first; kept by the page, never stored.
    history: Annotated[list[ChatTurn], Field(max_length=12)] = []


def _check_chat_budget(request: Request, settings: Settings, user: User) -> None:
    limiter = request.app.state.chat_limiter
    if limiter is None:
        return
    wait = limiter.blocked_for(user.id)
    if wait is not None:
        raise AppError(
            "question_limit_reached",
            f"Question limit reached ({settings.analyst_chat_per_user_per_hour} per hour). "
            f"Try again in about {max(1, wait // 60)} minute(s).",
            429,
        )
    limiter.record(user.id)


@router.post("/analyst/chat")
async def chat(
    body: ChatRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[User, Depends(require_user)],
) -> Envelope[ChatReply]:
    """Answers a question about the workspace's stored alerts as a whole. Every statement
    cites the metric or alert it rests on; the analyst advises and never acts."""
    _check_chat_budget(request, settings, user)
    service = analyst_service(request, settings)
    store = alert_store(request, settings)
    history = [(turn.role, turn.text) for turn in body.history]

    def run() -> ChatReply:
        return service.answer(body.question, history, build_snapshot(store))

    return ok(await run_in_threadpool(run))
