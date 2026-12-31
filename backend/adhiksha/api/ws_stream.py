"""WebSocket live event streaming endpoint with ?last_seq= replay and heartbeat."""

from __future__ import annotations

import asyncio
import datetime as dt
import uuid

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from adhiksha.api.deps import AppContainer, verify_ws_token
from adhiksha.schemas.api import WSEventEnvelope

router = APIRouter(tags=["websocket"])


@router.websocket("/ws/cases/{case_id}/stream")
async def stream_case_events(
    websocket: WebSocket,
    case_id: str,
    last_seq: int = Query(default=0, ge=0),
    ticket: str | None = Query(default=None),
    token: str | None = Query(default=None),
) -> None:
    container: AppContainer = websocket.app.state.container
    expected = container.settings.adhiksha_api_key.get_secret_value().strip()
    auth_required = container.settings.effective_auth_mode == "required" or bool(expected)

    authorized = False
    if ticket:
        ticket_officer = container.ws_ticket_store.consume(ticket, case_id)
        if ticket_officer is not None:
            if ticket_officer.auth_method == "local_jwt":
                auth_state = container.officer_store.get_auth_state(ticket_officer.officer_id)
                authorized = (
                    auth_state is None
                    or (auth_state[0] and ticket_officer.token_version == auth_state[1])
                )
            else:
                authorized = True
    elif not auth_required:
        authorized = True
    elif token and container.settings.legacy_ws_api_key_allowed and expected:
        authorized = verify_ws_token(expected, token)

    if not authorized:
        await websocket.close(code=4401)
        return

    await websocket.accept()
    queue = container.event_bus.subscribe(case_id)
    highest_sent = last_seq
    try:
        # 1. Replay persisted events strictly newer than last_seq.
        for evt in container.event_bus.replay_since(case_id, last_seq=last_seq):
            await websocket.send_json(evt.model_dump(mode="json"))
            highest_sent = max(highest_sent, evt.seq)

        # 2. Forward live events while deduplicating anything already replayed.
        while True:
            try:
                live_evt = await asyncio.wait_for(queue.get(), timeout=15.0)
                if live_evt.seq <= highest_sent:
                    continue
                highest_sent = live_evt.seq
                await websocket.send_json(live_evt.model_dump(mode="json"))
            except TimeoutError:
                hb = WSEventEnvelope(
                    event_id=f"hb_{uuid.uuid4().hex[:8]}",
                    seq=max(1, highest_sent),
                    case_id=case_id,
                    timestamp_utc=dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    type="heartbeat",
                    agent="ws_stream",
                    payload={"alive": True},
                )
                await websocket.send_json(hb.model_dump(mode="json"))
    except WebSocketDisconnect:
        pass
    finally:
        container.event_bus.unsubscribe(case_id, queue)
