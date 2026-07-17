"""
TrustWatcher — background loop that fires trust events based on
observable system state. Runs inside aidad, checks every 60 s.

It keeps a small state file at /run/aida/trust_state.json so it
doesn't double-count events across restarts.
"""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from identity.trust import apply_event
from identity.verify import load_all, IdentityError

log = logging.getLogger(__name__)

_STATE_PATH   = Path("/run/aida/trust_state.json")
_SESSION_DIR  = Path("/run/aida/sessions")
_LOG_PATH     = Path("/var/log/aida/daemon.log")
_CHECK_INTERVAL = 60  # seconds


class TrustWatcher:
    def __init__(self) -> None:
        self._state: dict = self._load_state()

    def _load_state(self) -> dict:
        if _STATE_PATH.exists():
            try:
                return json.loads(_STATE_PATH.read_text())
            except Exception:
                pass
        return {}

    def _save_state(self) -> None:
        try:
            _STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
            _STATE_PATH.write_text(json.dumps(self._state, indent=2))
        except Exception as exc:
            log.debug("Could not save trust state: %s", exc)

    def _already_fired(self, uid: str, event: str, key: str) -> bool:
        return self._state.get(f"{uid}:{event}:{key}", False)

    def _mark_fired(self, uid: str, event: str, key: str) -> None:
        self._state[f"{uid}:{event}:{key}"] = True
        self._save_state()

    async def _check_sessions(self) -> None:
        try:
            sessions = load_all(session_dir=_SESSION_DIR)
        except Exception:
            return

        now = datetime.now(timezone.utc)

        for id_file in sessions:
            uid = id_file.payload.uid

            # first_login — fire once ever per uid
            if not self._already_fired(uid, "first_login", "ever"):
                id_file = apply_event(id_file, "first_login", _SESSION_DIR)
                self._mark_fired(uid, "first_login", "ever")
                log.info("Trust: first_login for %s", uid)

            # uptime_7d — fire once per calendar week
            week_key = now.strftime("%Y-W%W")
            uptime_days = self._state.get(f"{uid}:uptime_days", 0)
            if uptime_days >= 7 and not self._already_fired(uid, "uptime_7d", week_key):
                id_file = apply_event(id_file, "uptime_7d", _SESSION_DIR)
                self._mark_fired(uid, "uptime_7d", week_key)
                log.info("Trust: uptime_7d for %s", uid)

            # log_streak_30 — check log file continuity (simplified: file exists & recent)
            day_key = now.strftime("%Y-%m-%d")
            if _LOG_PATH.exists():
                mtime = datetime.fromtimestamp(_LOG_PATH.stat().st_mtime, tz=timezone.utc)
                age_hours = (now - mtime).total_seconds() / 3600
                if age_hours < 2:  # log was written within last 2 hours
                    streak = self._state.get(f"{uid}:log_streak", 0) + 1
                    self._state[f"{uid}:log_streak"] = streak
                    if streak >= 30 and not self._already_fired(uid, "log_streak_30", day_key):
                        id_file = apply_event(id_file, "log_streak_30", _SESSION_DIR)
                        self._mark_fired(uid, "log_streak_30", day_key)
                        log.info("Trust: log_streak_30 for %s", uid)
                else:
                    self._state[f"{uid}:log_streak"] = 0  # gap detected
                    id_file = apply_event(id_file, "log_gap", _SESSION_DIR)
                    log.info("Trust: log_gap for %s", uid)

            # increment uptime counter
            self._state[f"{uid}:uptime_days"] = uptime_days + (1/1440)  # ~1 min per check
            self._save_state()

    async def run(self) -> None:
        log.info("TrustWatcher started (interval=%ds)", _CHECK_INTERVAL)
        while True:
            try:
                await self._check_sessions()
            except Exception as exc:
                log.warning("TrustWatcher error: %s", exc)
            await asyncio.sleep(_CHECK_INTERVAL)


# ── Public helper called from other aidad modules ──────────────────────────

def fire(uid: str, event: str, session_dir: Path = _SESSION_DIR) -> None:
    """
    Fire a trust event for a specific user from anywhere in aidad.

    Usage:
        from aidad.trust_watcher import fire
        fire(user_uid, "capability_violation")
        fire(user_uid, "stamp_earned")
        fire(user_uid, "clean_session")
    """
    try:
        sessions = load_all(session_dir=session_dir)
        for id_file in sessions:
            if id_file.payload.uid == uid:
                apply_event(id_file, event, session_dir)
                return
    except IdentityError as exc:
        log.warning("fire(%s, %s): %s", uid, event, exc)
