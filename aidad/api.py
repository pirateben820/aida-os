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


class ImportCardBody(BaseModel):
    card: dict
    attestations: list[dict] = []


def _identity_db():
    """Open the identity store, or None where it is not provisioned."""
    from identity import store

    try:
        return store.open_db()
    except Exception:  # pragma: no cover - dev boxes without /var/lib/aida
        return None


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
        Public AIN lookup. Returns namespaced home_rank / home_trust,
        agreements and verified handles — never email, capabilities,
        keys or session data.

        Resolution order is store first, live sessions second. It used
        to be live sessions ONLY, which meant a public "who is this?"
        returned 404 whenever the person happened to be logged out —
        an identity that exists only while its owner is at the keyboard
        is not an identity.

        The lookup is recorded to THIS INSTANCE's observation log, not
        to the member's chain. It used to go to the member's chain, and
        that chain is published at /identity/ledger/{ain} — so asking
        who somebody was also published the list of everyone who had
        ever asked. Observations belong to the observer.
        """
        from identity import ain as ain_mod, ledger, load_all, store

        if not ain_mod.validate(ain):
            return {"error": "invalid AIN format or checksum"}

        norm = ain_mod.normalize(ain)

        def note_lookup():
            # Only for AINs we actually know. Logging misses too would
            # let anyone create a file per guessed AIN by hammering this
            # public endpoint.
            try:
                ledger.append_local(norm, "lookup", actor="api")
            except OSError:  # pragma: no cover - unwritable ledger dir
                pass

        conn = _identity_db()
        if conn is not None:
            card = store.known_card(conn, norm)
            if card is not None:
                note_lookup()
                local = store.permission_view(conn, norm)
                return {
                    "ain": card.payload.ain,
                    "display_name": card.payload.display_name,
                    "public_key": card.payload.public_key,
                    "fingerprint": card.fingerprint(),
                    "seq": card.payload.seq,
                    "expires_at": card.payload.expires_at,
                    "ain_derivation": card.payload.ain_derivation,
                    # Present only for people this instance actually
                    # admitted, and namespaced on the way out.
                    "home_rank": local["rank"] if local else "",
                    "home_trust": local["trust_score"] if local else 0,
                    "local_member": local is not None,
                }

        try:
            sessions = load_all()
        except Exception:
            sessions = []
        for id_file in sessions:
            if id_file.payload.ain == norm:
                note_lookup()
                return id_file.public_record()

        return {"error": "AIN not known to this node"}

    @app.get("/.well-known/aida/{ain}.json")
    async def well_known_card(ain: str):
        """
        Discovery tier 2: serve a member's card over plain HTTPS.

        Tier 1 is the member handing the file over — paste, QR, USB
        stick — and that path must never stop working, so this endpoint
        is a convenience and never a dependency. Anything it returns is
        self-verifying, which is why it is safe to let any mirror serve
        it: the signature decides, not the hostname.
        """
        from identity import ain as ain_mod, store

        if not ain_mod.validate(ain):
            return {"error": "invalid AIN format or checksum"}
        conn = _identity_db()
        if conn is None:
            return {"error": "identity store not available on this node"}
        card = store.known_card(conn, ain_mod.normalize(ain))
        if card is None:
            return {"error": "no card on file for this AIN"}
        return card.model_dump()

    @app.post("/identity/import")
    async def identity_import(body: ImportCardBody):
        """
        Take in a foreign card. Read-only by construction.

        There is no code path from here to `local_members`, so this
        cannot grant anything — not "does not currently grant", cannot.
        Attestations ride along as evidence and are worth zero unless
        their issuer is on this instance's allowlist.
        """
        from identity import store
        from identity.attest import Attestation
        from identity.card import EquivocationError, MemberCard

        conn = _identity_db()
        if conn is None:
            return {"error": "identity store not available on this node"}
        try:
            card = MemberCard.model_validate(body.card)
            attestations = [Attestation.model_validate(a) for a in body.attestations]
            result = store.import_card(conn, card, attestations=attestations)
        except store.RevokedIdentity as exc:
            return {"error": f"revoked: {exc}"}
        except EquivocationError as exc:
            return {"error": f"equivocation: {exc}"}
        except (ValueError, TypeError) as exc:
            return {"error": str(exc)}

        from identity import ledger
        ledger.append_local(card.payload.ain, "card_imported", actor="api",
                            detail={"seq": card.payload.seq})
        return result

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
        """Step 2 — node fetches the proof over Tor and upgrades the id to REAL."""
        from identity import ain as ain_mod, onion

        if not ain_mod.validate(body.ain):
            return {"error": "invalid AIN"}
        try:
            ok = onion.verify_ownership(ain_mod.normalize(body.ain))
        except (ValueError, TimeoutError) as exc:
            return {"error": str(exc)}
        return {"verified": ok, "grade": "real" if ok else "local"}

    @app.post("/identity/admission")
    async def identity_admission(body: AdmissionBody):
        """
        A place (Discord bot, website) asks: can this AIN enter?
        Returns ok=true, or ok=false plus the exact to-do list the
        user still needs (verify email, prove onion, sign terms...).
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
        """
        The member's own signed chain — genesis, device changes, key
        rotations, signed agreements. Every block carries the member's
        signature, so a caller can check this history without trusting
        the node that served it.

        This instance's observation log is deliberately NOT here. That
        log holds who looked this member up, and publishing it turned
        a lookup endpoint into a surveillance feed. It is available to
        the operator via `aida-id ledger <ain> --local` and to nobody
        else.
        """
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
            "note": "member-signed events only; this node's observations are private",
        }

    return app
