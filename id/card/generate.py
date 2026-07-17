"""
card_art/generate.py — download AI-generated backgrounds for each tier.

Uses Pollinations.ai (free, no API key).
Run once: python card_art/generate.py

Output: card_art/{crew,pathfinder,captain,admiral}-bg.png
"""
import asyncio
import sys
from pathlib import Path
from urllib.parse import quote

OUT = Path(__file__).parent

TIERS = {
    "crew": {
        "prompt": "dark stormy night ocean moonlight reflecting on black waves tall lighthouse in distance atmospheric dramatic oil painting style dark navy indigo cinematic highly detailed no text no people",
        "seed": 42,
    },
    "pathfinder": {
        "prompt": "aged antique nautical sea chart parchment compass rose filigree sea serpent ocean depth contours dark teal green candlelit detailed cartographic illustration no text no people",
        "seed": 137,
    },
    "captain": {
        "prompt": "tall sailing ship silhouette golden sunset dramatic ocean waves amber gold sky Turner oil painting romantic era warm light cinematic epic highly detailed no text no people",
        "seed": 291,
    },
    "admiral": {
        "prompt": "deep space purple violet nebula swirling galaxy sacred geometry glowing runes ancient stone archway cosmic fantasy art dark mystical cinematic highly detailed no text no people",
        "seed": 503,
    },
}


async def fetch_one(tier: str, cfg: dict) -> None:
    try:
        import httpx
    except ImportError:
        print("Run: pip install httpx")
        sys.exit(1)

    out_path = OUT / f"{tier}-bg.png"
    if out_path.exists():
        print(f"  {tier}: already exists, skipping (delete to regenerate)")
        return

    url = (
        f"https://image.pollinations.ai/prompt/{quote(cfg['prompt'])}"
        f"?width=600&height=900&nologo=true&seed={cfg['seed']}&model=flux"
    )
    print(f"  {tier}: generating... ", end="", flush=True)
    async with httpx.AsyncClient(timeout=120) as client:
        r = await client.get(url)
        r.raise_for_status()
        out_path.write_bytes(r.content)
    print(f"saved → {out_path.name}  ({len(r.content)//1024} KB)")


async def main() -> None:
    print("AIDA OS — card art generator")
    print("=" * 40)
    for tier, cfg in TIERS.items():
        await fetch_one(tier, cfg)
    print("\nDone. Drop these into /usr/share/aida/card-art/ on the installed system.")


if __name__ == "__main__":
    asyncio.run(main())
