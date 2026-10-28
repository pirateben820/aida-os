"""
aida-id — command line for the .id identity system.

Commands
--------
  aida-id new <username>          issue a dev .id (local grade)
  aida-id show [session_id]       print the current card as text
  aida-id card                    open the visual card in a browser
  aida-id validate <ain>          offline AIN checksum check
  aida-id lookup <ain>            query a node's public lookup endpoint
  aida-id ledger <ain>            print + verify the local hash chain
  aida-id prove <ain> <onion>     run the onion ownership challenge (one anchor)
  aida-id anchors [session_id]    trust points toward REAL, and what to add

A card starts LOCAL and becomes REAL at 100 trust points from its anchors:
an official node's countersign (100), a Tor onion (100), vouches from REAL
members (40 each, up to 100), linked accounts (50 each, up to 75), play
history on an official place (50), a passkey (25).
"""
from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from pathlib import Path


def _cmd_new(args) -> int:
    from .issuer import issue
    id_file = issue(
        username=args.username,
        display_name=args.display_name or args.username.title(),
        session_dir=Path(args.session_dir),
    )
    print(f"Issued: {id_file.summary()}")
    print(f"AIN:    {id_file.payload.ain}")
    print(f"Grade:  {id_file.grade()}")
    return 0


def _cmd_show(args) -> int:
    from .verify import load, load_all, IdentityError
    try:
        if args.session_id:
            id_file = load(args.session_id, session_dir=Path(args.session_dir))
            files = [id_file]
        else:
            files = load_all(session_dir=Path(args.session_dir))
    except IdentityError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if not files:
        print("no active sessions")
        return 1
    for f in files:
        p = f.payload
        print(f"┌─ {p.display_name} ({p.username})  [{p.rank.upper()} · {f.grade().upper()}]")
        print(f"│  AIN    {p.ain}")
        print(f"│  trust  {p.trust_score}/10   stamps {len(p.stamps)}")
        print(f"│  anchors {f.anchor_points()}/100 toward REAL")
        for a in p.anchors:
            until = f" until {a.expires_at}" if a.expires_at else ""
            print(f"│    {a.kind:<15} {a.evidence}  ({a.attester}){until}")
        if p.onion_address:
            print(f"│  onion  {p.onion_address}.onion")
        print(f"│  agreements  {', '.join(a.id for a in p.agreements) or '—'}")
        print(f"└─ expires {p.expires_at}")
    return 0


def _cmd_card(args) -> int:
    html = Path(__file__).parent / "assets" / "card.html"
    if not html.exists():
        print("card assets not installed", file=sys.stderr)
        return 1
    webbrowser.open(html.as_uri())
    print(f"opened {html}")
    return 0


def _cmd_validate(args) -> int:
    from . import ain
    ok = ain.validate(args.ain)
    print("valid" if ok else "INVALID (format or checksum)")
    return 0 if ok else 1


def _cmd_lookup(args) -> int:
    import urllib.request
    url = f"{args.node.rstrip('/')}/identity/lookup/{args.ain}"
    with urllib.request.urlopen(url, timeout=15) as r:
        print(json.dumps(json.loads(r.read()), indent=2))
    return 0


def _cmd_ledger(args) -> int:
    from . import ledger
    ok, bad = ledger.verify_chain(args.ain)
    print(f"chain: {'VALID' if ok else f'BROKEN at block {bad}'}")
    print(f"tip:   {ledger.anchor(args.ain)}")
    for b in ledger.read(args.ain):
        print(f"  #{b['index']:>3}  {b['ts']}  {b['event']:<22} {b['actor']}")
    return 0 if ok else 1


def _cmd_anchors(args) -> int:
    from . import anchors
    from .verify import load, load_all, IdentityError
    try:
        files = ([load(args.session_id, session_dir=Path(args.session_dir))]
                 if args.session_id else load_all(session_dir=Path(args.session_dir)))
    except IdentityError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for f in files:
        print(f"{f.payload.display_name}: {f.grade().upper()}, {f.anchor_points()}/{anchors.THRESHOLD} points")
        for kind, points in anchors.score(f.payload).items():
            print(f"  {kind:<15} {points}")
        for line in anchors.todo(f.payload):
            print(f"  - {line}")
    return 0


def _cmd_prove(args) -> int:
    from . import onion
    challenge = onion.create_challenge(args.ain, args.onion)
    print("challenge created. Publish this string at:")
    print(f"  http://{args.onion.removesuffix('.onion')}.onion/.aida/proof")
    print(f"\n  {challenge}\n")
    input("press Enter when it is being served (10 min limit)... ")
    from .verify import load_all
    holder = next(
        (f for f in load_all(session_dir=Path(args.session_dir)) if f.payload.ain == args.ain),
        None,
    )
    ok = onion.verify_ownership(args.ain, id_file=holder, session_dir=Path(args.session_dir))
    print(
        "VERIFIED — onion anchor recorded (100 points: REAL on its own)"
        if ok else "verification failed"
    )
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(prog="aida-id", description=__doc__)
    ap.add_argument("--session-dir", default="/run/aida/sessions")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("new"); p.add_argument("username"); p.add_argument("--display-name", default=""); p.set_defaults(fn=_cmd_new)
    p = sub.add_parser("show"); p.add_argument("session_id", nargs="?"); p.set_defaults(fn=_cmd_show)
    p = sub.add_parser("card"); p.set_defaults(fn=_cmd_card)
    p = sub.add_parser("validate"); p.add_argument("ain"); p.set_defaults(fn=_cmd_validate)
    p = sub.add_parser("lookup"); p.add_argument("ain"); p.add_argument("--node", default="http://localhost:8421"); p.set_defaults(fn=_cmd_lookup)
    p = sub.add_parser("ledger"); p.add_argument("ain"); p.set_defaults(fn=_cmd_ledger)
    p = sub.add_parser("prove", help="prove a Tor onion address: one anchor, 100 points"); p.add_argument("ain"); p.add_argument("onion"); p.set_defaults(fn=_cmd_prove)
    p = sub.add_parser("anchors", help="trust points toward REAL and what to add"); p.add_argument("session_id", nargs="?"); p.set_defaults(fn=_cmd_anchors)

    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
