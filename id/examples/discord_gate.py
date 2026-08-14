"""
Example: Discord bot door-check using an AIN.

The user types  /join AIDA-7K3M-XR9P-2QW4-J  in your server.
The bot validates offline, then asks their home node whether they
meet this server's requirements — and if not, tells them exactly
what's missing.

pip install aida-id httpx
"""
import httpx
from identity import ain

NODE = "http://localhost:8421"          # the user's home node
PLACE = {
    "place_id": "discord:guild/123456789",
    "label": "AIDA Fleet HQ",
    "min_stage": "real",                # onion anchor required
    "required_agreements": ["discord-conduct-v1"],
    "min_trust": 3,
}


async def on_join_command(user_ain: str) -> str:
    # 1. free, offline — reject typos instantly
    if not ain.validate(user_ain):
        return "That AIN is not valid (checksum failed). Check for typos."

    # 2. ask their node
    async with httpx.AsyncClient(timeout=15) as http:
        r = await http.post(f"{NODE}/identity/admission",
                            json={"ain": ain.normalize(user_ain), **PLACE})
        result = r.json()

    if result.get("ok"):
        # Grant the Discord role that matches their rank.
        #
        # Note `home_rank`, not `rank`. Everything that crosses an
        # instance boundary is namespaced, so a stray
        # `local_user.update(lookup)` raises a KeyError instead of
        # quietly promoting somebody. What the number means here is
        # THIS server's decision — the node is stating an opinion, not
        # issuing a credential.
        lookup = (await _lookup(ain.normalize(user_ain)))
        return f"Welcome aboard, {lookup['display_name']}! Rank: {lookup['home_rank']}"

    todo = "\n".join(f"  • {m}" for m in result.get("missing", []))
    return f"Not yet — you still need to:\n{todo}"


async def _lookup(user_ain: str) -> dict:
    async with httpx.AsyncClient(timeout=15) as http:
        r = await http.get(f"{NODE}/identity/lookup/{user_ain}")
        return r.json()
