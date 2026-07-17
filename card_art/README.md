# Card Background Art

Four commissioned background images, one per rank tier.

## Specs

| File | Tier | Accent | Scene |
|---|---|---|---|
| `crew-bg.png` | Crew | Blue | Night ocean, moon, stars |
| `pathfinder-bg.png` | Pathfinder | Teal | Antique nautical chart |
| `captain-bg.png` | Captain | Gold | Golden sunset tall ship |
| `admiral-bg.png` | Admiral | Purple | Cosmic nebula through stone arch |

**Canvas size:** 600 × 900px (2:3 portrait)  
**Format:** PNG, sRGB  
**Rule:** All images must be dark enough for white text to read over a 70% opacity overlay.

## Where they go

Installed system: `/usr/share/aida/card-art/<tier>-bg.png`  
Dev override: set `AIDA_CARD_ART_DIR` env var to any local path.

## Generating with an image model

Full prompts and negative prompts are in [`prompts.yaml`](prompts.yaml).

```bash
# Example with ComfyUI / SDXL
python generate_card_art.py --tier crew --out card_art/crew-bg.png
```

## Per-user art (future)

The `.id` file has `card_art_url` and `card_art_prompt` fields.
When those are set, the card renderer uses the user's personal art instead of the
tier default. aidad generates these after first login using the MPI layer.
