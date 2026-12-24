"""Multi-turn jailbreak & escalation state tracker (crescendo defense)."""

from __future__ import annotations

from threading import Lock
from pydantic import BaseModel, Field


class SessionState(BaseModel):
    session_id: str
    turn_count: int = 0
    cumulative_risk: float = 0.0
    suspicious_turns: int = 0
    escalated: bool = False
    flags_history: list[str] = Field(default_factory=list)


class SessionEscalationTracker:
    """Tracks progressive risk accumulation across turns for each conversation session."""

    def __init__(self, *, decay: float = 0.80, block_threshold: float = 0.75) -> None:
        self._decay = decay
        self._block_threshold = block_threshold
        self._lock = Lock()
        self._sessions: dict[str, SessionState] = {}

    def record_turn(self, session_id: str, *, turn_risk: float, flags: list[str] | None = None) -> SessionState:
        with self._lock:
            state = self._sessions.get(session_id) or SessionState(session_id=session_id)
            turn_risk = max(0.0, min(1.0, float(turn_risk)))
            new_turns = state.turn_count + 1
            new_suspicious = state.suspicious_turns + (1 if turn_risk >= 0.30 else 0)
            # Exponentially decayed sum + incremental crescendo momentum bonus
            momentum = 0.12 if new_suspicious >= 3 else (0.04 if new_suspicious == 2 else 0.0)
            cumulative = min(1.0, (state.cumulative_risk * self._decay) + turn_risk + momentum)
            merged_flags = list(dict.fromkeys([*state.flags_history, *(flags or [])]))[-20:]
            escalated = cumulative >= self._block_threshold or state.escalated
            updated = SessionState(
                session_id=session_id,
                turn_count=new_turns,
                cumulative_risk=round(cumulative, 4),
                suspicious_turns=new_suspicious,
                escalated=escalated,
                flags_history=merged_flags,
            )
            self._sessions[session_id] = updated
            return updated

    def get_state(self, session_id: str) -> SessionState:
        with self._lock:
            return self._sessions.get(session_id) or SessionState(session_id=session_id)

    def reset(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)
