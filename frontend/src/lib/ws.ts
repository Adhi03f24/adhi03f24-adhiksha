"use client";

import { useEffect, useRef, useState } from "react";

import { api, getWsBaseUrl } from "./api";
import type { WSEventEnvelope } from "./types";

export interface UseCaseStreamResult {
  events: WSEventEnvelope[];
  connectionState: "connecting" | "open" | "reconnecting" | "closed";
  lastSeq: number;
  clearEvents: () => void;
}

export function useCaseStream(
  caseId: string | null,
  onEvent?: (evt: WSEventEnvelope) => void
): UseCaseStreamResult {
  const [events, setEvents] = useState<WSEventEnvelope[]>([]);
  const [connectionState, setConnectionState] =
    useState<UseCaseStreamResult["connectionState"]>("connecting");
  const [lastSeq, setLastSeq] = useState(0);

  const lastSeqRef = useRef(0);
  const seenIdsRef = useRef<Set<string>>(new Set());
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    if (!caseId) return;

    let cancelled = false;
    let socket: WebSocket | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let attempts = 0;

    // Reset state when switching cases.
    lastSeqRef.current = 0;
    seenIdsRef.current.clear();
    setEvents([]);
    setLastSeq(0);

    const scheduleReconnect = () => {
      if (cancelled) return;
      setConnectionState("reconnecting");
      const delay = Math.min(8000, 1000 * 2 ** attempts);
      attempts += 1;
      retryTimer = setTimeout(() => void connect(), delay);
    };

    const connect = async () => {
      if (cancelled) return;
      setConnectionState(attempts === 0 ? "connecting" : "reconnecting");

      let ticketParam = "";
      try {
        const res = await api.issueWsTicket(caseId);
        if (cancelled) return;
        ticketParam = `&ticket=${encodeURIComponent(res.ticket)}`;
      } catch {
        // Retry if backend is temporarily unavailable or auth expired.
        scheduleReconnect();
        return;
      }

      const url = `${getWsBaseUrl()}/ws/cases/${encodeURIComponent(caseId)}/stream?last_seq=${lastSeqRef.current}${ticketParam}`;

      try {
        socket = new WebSocket(url);
      } catch {
        scheduleReconnect();
        return;
      }

      socket.onopen = () => {
        if (cancelled) return;
        attempts = 0;
        setConnectionState("open");
      };

      socket.onmessage = (msg) => {
        if (cancelled) return;
        try {
          const evt = JSON.parse(String(msg.data)) as WSEventEnvelope;
          if (evt.type === "heartbeat") return;
          if (seenIdsRef.current.has(evt.event_id)) return;
          seenIdsRef.current.add(evt.event_id);
          if (evt.seq > lastSeqRef.current) {
            lastSeqRef.current = evt.seq;
            setLastSeq(evt.seq);
          }
          setEvents((prev) => {
            const next = [...prev, evt];
            next.sort((a, b) => a.seq - b.seq);
            return next;
          });
          onEventRef.current?.(evt);
        } catch {
          // ignore malformed frames
        }
      };

      socket.onerror = () => {
        socket?.close();
      };

      socket.onclose = () => {
        scheduleReconnect();
      };
    };

    void connect();

    return () => {
      cancelled = true;
      if (retryTimer) clearTimeout(retryTimer);
      socket?.close();
      setConnectionState("closed");
    };
  }, [caseId]);

  const clearEvents = () => {
    setEvents([]);
  };

  return { events, connectionState, lastSeq, clearEvents };
}
