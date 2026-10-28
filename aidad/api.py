"""FastAPI application — REST + WebSocket interface for aidad."""
from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import FastAPI
from pydantic import BaseModel

if TYPE_CHECKING:
    from aidad.daemon import AidaDaemon


class ScheduleRequestBody(BaseModel):
    skill: str
    agent: str
    require_local: bool = False


class OnionChallengeBody(BaseModel):
    ain: str
    onion_address: str


class OnionVerifyBody(BaseModel):
    ain: str


class AdmissionBody(BaseModel):
    ain: str
    place_id: str
    label: str = ""
    min_stage: str = "local"
    required_agreements: list[str] = []
    min_trust: int = 0


def build_app(daemon: "AidaDaemon") -> FastAPI:
    app = FastAPI(title="aidad", version="0.1.0")

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.get("/hardware")
    async def hardware():
        return daemon.hardware.to_dict()

    @app.get("/models")
    async def models():
        return [m.model_dump() for m in daemon.registry.all()]

    @app.post("/schedule")
    async def schedule(body: ScheduleRequestBody):
        from aidad.scheduler import ScheduleRequest

        req = ScheduleRequest(
            skill=body.skill,
            agent=body.agent,
            require_local=body.require_local,
        )
        result = daemon.scheduler.select(req)
        if result is None:
            return {"error": "no model available for requested skill"}
        return {
            "model": result.model.id,
            "provider": result.provider,
            "litellm_model_id": result.litellm_model_id,
        }

    # --- Seeder endpoints ---

    @app.get("/seeder/stats")
    async def seeder_stats():
        if daemon.seeder is None:
            return {"error": "seeder not available (install python-libtorrent)"}
        return daemon.seeder.stats()

    @app.post("/seeder/seed/{model_id:path}")
    async def seeder_seed(model_id: str):
        if daemon.seeder is None:
            return {"error": "seeder not available"}
        try:
            magnet = daemon.seeder.seed(model_id)
            return {"model": model_id, "magnet": magnet}
        except FileNotFoundError:
            return {"error": f"model '{model_id}' has not been pulled yet"}

    @app.get("/seeder/magnets")
    async def seeder_magnets():
        """Return the known magnet links from config/model_torrents.yaml."""
        import yaml
        from pathlib import Path

        registry_path = Path(__file__).parent.parent / "config" / "model_torrents.yaml"
        if not registry_path.exists():
            return {}
        return yaml.safe_load(registry_path.read_text()) or {}

    # --- Identity endpoints (public — what Discord bots / websites use) ---

    @app.get("/identity/lookup/{ain}")
    async def identity_lookup(ain: str):
        """
        Public AIN lookup. Returns rank, trust, agreements, verified
        handles — never email, capabilities, or session data.
        Every lookup is recorded to the AIN's ledger so the user can
        see who checked their card.
        """
        from identity import ain as ain_mod, ledger, load_all

        if not ain_mod.validate(ain):
            return {"error": "invalid AIN format or checksum"}

        norm = ain_mod.normalize(ain)
        try:
            sessions = load_all()
        except Exception:
            sessions = []

        for id_file in sessions:
            if id_file.payload.ain == norm:
                ledger.append(norm, "lookup", actor="api")
                return id_file.public_record()
        return {"error": "AIN not found or not active on this node"}

    @app.post("/identity/onion/challenge")
    async def onion_challenge(body: OnionChallengeBody):
        """
        Step 1 of proving you own an onion address. Returns the challenge
        string; publish it at http://<your-onion>.onion/.aida/proof then
        call /identity/onion/verify within 10 minutes.
        """
        from identity import ain as ain_mod, onion

        if not ain_mod.validate(body.ain):
            return {"error": "invalid AIN"}
        if not onion.validate_address(body.onion_address):
            return {"error": "invalid v3 onion address (offline checksum failed)"}
        challenge = onion.create_challenge(ain_mod.normalize(body.ain), body.onion_address)
        return {
            "challenge": challenge,
            "publish_at": f"http://{body.onion_address.removesuffix('.onion')}.onion/.aida/proof",
            "expires_in_s": 600,
        }

    @app.post("/identity/onion/verify")
    async def onion_verify(body: OnionVerifyBody):
        """Step 2 — node fetches the proof over Tor and records an onion anchor.

        An onion is one of six anchors (identity/anchors.py) and is worth
        100 points, so it makes the id REAL on its own. The grade returned
        is the id's computed grade, not an assumption that a passed
        challenge means REAL.
        """
        from identity import ain as ain_mod, load_all, onion

        if not ain_mod.validate(body.ain):
            return {"error": "invalid AIN"}
        norm = ain_mod.normalize(body.ain)
        holder = None
        try:
            holder = next((s for s in load_all() if s.payload.ain == norm), None)
        except Exception:
            holder = None
        try:
            ok = onion.verify_ownership(norm, id_file=holder)
        except (ValueError, TimeoutError) as exc:
            return {"error": str(exc)}
        return {
            "verified": ok,
            "grade": holder.grade() if holder is not None else ("unknown" if ok else "local"),
            "anchor_points": holder.anchor_points() if holder is not None else None,
        }

    @app.post("/identity/admission")
    async def identity_admission(body: AdmissionBody):
        """
        A place (Discord bot, website) asks: can this AIN enter?
        Returns ok=true, or ok=false plus the exact to-do list the
        user still needs (verify email, the anchors that would make the
        card REAL and what each is worth, sign terms...).
        """
        from identity import ain as ain_mod, load_all
        from identity.enroll import PlaceRequirement, check_admission, stage_of

        if not ain_mod.validate(body.ain):
            return {"error": "invalid AIN"}
        norm = ain_mod.normalize(body.ain)

        id_file = None
        try:
            for s in load_all():
                if s.payload.ain == norm:
                    id_file = s
                    break
        except Exception:
            pass

        place = PlaceRequirement(
            place_id=body.place_id,
            label=body.label,
            min_stage=body.min_stage,
            required_agreements=body.required_agreements,
            min_trust=body.min_trust,
        )
        ok, missing = check_admission(id_file, place)
        return {
            "ain": norm,
            "stage": stage_of(id_file),
            "ok": ok,
            "missing": missing,
        }

    @app.get("/identity/ledger/{ain}")
    async def identity_ledger(ain: str):
        """Audit trail for an AIN — the full hash chain plus validity check."""
        from identity import ain as ain_mod, ledger

        if not ain_mod.validate(ain):
            return {"error": "invalid AIN format or checksum"}
        norm = ain_mod.normalize(ain)
        ok, bad_index = ledger.verify_chain(norm)
        return {
            "ain": norm,
            "chain_valid": ok,
            "first_bad_block": bad_index,
            "tip_hash": ledger.anchor(norm),
            "blocks": ledger.read(norm),
        }

    return app
