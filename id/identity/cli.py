"""
aida-id — command line for the .id identity system.

Identity you hold
-----------------
  aida-id keygen                  create your member keypair
  aida-id issue-card              cut a self-signed card from your key
  aida-id verify <file>           verify a card or presentation OFFLINE
  aida-id present <card.json>     build a presentation to hand someone

Instance side
-------------
  aida-id attest <card.json>      sign an attestation about a member
  aida-id import <file>           take in a foreign card (grants nothing)
  aida-id allow <issuer-key>      add an issuer to the allowlist

Sessions & lookups
------------------
  aida-id new <username>          issue a dev .id (local grade)
  aida-id show [session_id]       print the current card as text
  aida-id card                    open the visual card in a browser
  aida-id validate <ain>          offline AIN checksum check
  aida-id lookup <ain>            query a node's public lookup endpoint
  aida-id ledger <ain>            print + verify the member's hash chain
  aida-id prove <ain> <onion>     run the onion ownership challenge

`verify` is the one that matters. It touches no network, no registry
and no key file — a card is checked against the key inside it, which
is what makes it work on a machine that has never heard of you.
"""
from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from pathlib import Path


def _fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 1


# ---------------------------------------------------------------------------
# Identity you hold
# ---------------------------------------------------------------------------

def _cmd_keygen(args) -> int:
    from . import ain as ain_mod, keys

    path = Path(args.key) if args.key else keys.member_key_path()
    if path.exists() and not args.force:
        return _fail(f"{path} already exists (pass --force to overwrite — "
                     "this destroys the identity it holds)")
    key = keys.generate()
    keys.save_private(key, path, passphrase=args.passphrase)
    spec = keys.public_of(key)
    pub_path = path.with_suffix(".pub")
    pub_path.write_text(spec + "\n", encoding="utf-8")

    print(f"private  {path}")
    print(f"public   {pub_path}")
    print(f"key      {spec}")
    print(f"finger   {keys.fingerprint(spec)}")
    print(f"AIN      {ain_mod.derive(spec)}")
    print()
    print("Back this key up now. It IS your identity — there is no reset,")
    print("no recovery email, and no administrator who can reissue it.")
    return 0


def _cmd_issue_card(args) -> int:
    from . import card as card_mod, keys, ledger

    key = keys.load_private(Path(args.key) if args.key else keys.member_key_path(),
                            passphrase=args.passphrase)
    tip = ledger.anchor(args.ain) if args.ain else card_mod.ZERO_TIP
    card = card_mod.issue_card(
        key,
        display_name=args.display_name,
        ain=args.ain or "",
        seq=args.seq,
        ttl_days=args.ttl_days,
        ledger_tip=tip,
    )
    out = Path(args.out)
    card.to_file(out)
    print(f"card     {out}")
    print(f"AIN      {card.payload.ain} ({card.payload.ain_derivation})")
    print(f"seq      {card.payload.seq}   expires {card.payload.expires_at}")
    print(f"finger   {card.fingerprint()}")
    return 0


def _cmd_verify(args) -> int:
    from . import card as card_mod, presentation as pres_mod

    raw = json.loads(Path(args.file).read_text(encoding="utf-8"))
    kind = (raw.get("payload") or {}).get("kind", "")
    allowlist = args.allow or []

    if kind == pres_mod.PRESENTATION_KIND:
        pres = pres_mod.Presentation.model_validate(raw)
        verdict = pres_mod.verify_presentation(pres, allowlist=allowlist)
        shown = pres_mod.render(pres, verdict)
        print(json.dumps(shown, indent=2, sort_keys=True))
    elif kind == card_mod.CARD_KIND:
        card = card_mod.MemberCard.model_validate(raw)
        verdict = card_mod.verify_card(card, require_derived_ain=args.strict)
        print(f"AIN      {verdict.ain}")
        print(f"key      {card.fingerprint()}")
        print(f"seq      {verdict.seq}   expires {card.payload.expires_at}")
        print(f"bound    {'yes — AIN derives from this key' if verdict.ain_bound else 'no (legacy AIN)'}")
    else:
        return _fail(f"not an AIDA identity document (kind={kind!r})")

    print()
    if verdict.ok:
        print("VERIFIED")
        return 0
    for reason in verdict.reasons:
        print(f"  ✗ {reason}")
    print("NOT VERIFIED")
    return 1


def _cmd_present(args) -> int:
    from . import attest as attest_mod, card as card_mod, keys
    from . import presentation as pres_mod

    key = keys.load_private(Path(args.key) if args.key else keys.member_key_path(),
                            passphrase=args.passphrase)
    card = card_mod.MemberCard.from_file(Path(args.card))
    attestations = [attest_mod.Attestation.from_file(Path(p)) for p in (args.attach or [])]

    pres = pres_mod.build_presentation(
        key, card,
        disclose=args.disclose or [],
        attestations=attestations,
        background=args.background,
        audience=args.audience,
        ttl_days=args.ttl_days,
    )
    out = Path(args.out)
    pres.to_file(out)
    print(f"presentation  {out}")
    print(f"discloses     {', '.join(pres.payload.disclose) or '— nothing optional'}")
    print(f"attached      {len(attestations)} attestation(s)")
    print(f"expires       {pres.payload.expires_at}")
    return 0


# ---------------------------------------------------------------------------
# Instance side
# ---------------------------------------------------------------------------

def _cmd_attest(args) -> int:
    from . import attest as attest_mod, card as card_mod, keys

    key = keys.load_private(Path(args.key), passphrase=args.passphrase)
    card = card_mod.MemberCard.from_file(Path(args.card))
    verdict = card_mod.verify_card(card)
    if not verdict.signature_valid:
        return _fail("that card's signature does not verify — not attesting to it")

    art = attest_mod.AttestationArt(
        background_id=args.background_id,
        background_sha256=args.background_sha256,
        accent=args.accent,
        badge_label=args.badge or args.membership,
    )
    att = attest_mod.issue_attestation(
        key,
        subject_public_key=card.payload.public_key,
        subject_ain=card.payload.ain,
        membership=args.membership,
        home_rank=args.home_rank,
        home_trust=args.home_trust,
        art=art,
        issuer_label=args.issuer_label,
        ttl_days=args.ttl_days,
    )
    out = Path(args.out)
    att.to_file(out)
    print(f"attestation  {out}")
    print(f"about        {card.payload.ain}")
    print(f"membership   {args.membership or '—'}")
    print(f"expires      {att.payload.expires_at}")
    if art.is_present():
        print(f"art          {art.background_id or art.background_sha256[:12]}")
        print("             they may now wear this background wherever they present.")
    return 0


def _cmd_import(args) -> int:
    from . import attest as attest_mod, card as card_mod, store

    conn = store.open_db(Path(args.db))
    card = card_mod.MemberCard.from_file(Path(args.file))
    attestations = [attest_mod.Attestation.from_file(Path(p)) for p in (args.attach or [])]
    try:
        result = store.import_card(conn, card, attestations=attestations)
    except store.RevokedIdentity as exc:
        return _fail(str(exc))
    except card_mod.EquivocationError as exc:
        return _fail(str(exc))
    except ValueError as exc:
        return _fail(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))
    print()
    print("Stored as evidence. No rank was transferred and none can be —")
    print("`local_members` is the only table the permission check reads.")
    return 0


def _cmd_allow(args) -> int:
    from . import store

    conn = store.open_db(Path(args.db))
    store.allowlist_add(conn, args.issuer_key, label=args.label, added_by=args.by)
    print(f"allowlisted  {args.issuer_key}")
    print(f"label        {args.label or '—'}")
    print(f"added by     {args.by}")
    return 0


# ---------------------------------------------------------------------------
# Sessions & lookups
# ---------------------------------------------------------------------------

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
        return _fail(str(exc))
    if not files:
        print("no active sessions")
        return 1
    for f in files:
        p = f.payload
        print(f"┌─ {p.display_name} ({p.username})  [{p.rank.upper()} · {f.grade().upper()}]")
        print(f"│  AIN    {p.ain}")
        print(f"│  trust  {p.trust_score}/10   stamps {len(p.stamps)}")
        if p.onion_address:
            print(f"│  onion  {p.onion_address}.onion")
        print(f"│  agreements  {', '.join(a.id for a in p.agreements) or '—'}")
        print(f"└─ expires {p.expires_at}")
    return 0


def _cmd_card(args) -> int:
    html = Path(__file__).parent / "assets" / "card.html"
    if not html.exists():
        return _fail("card assets not installed")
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
    print(f"member chain: {'VALID' if ok else f'BROKEN at block {bad}'}")
    print(f"tip:          {ledger.anchor(args.ain)}")
    for b in ledger.read(args.ain):
        print(f"  #{b['index']:>3}  {b['ts']}  {b['event']:<22} signed")
    if args.local:
        print()
        print("this instance's observations (never published):")
        for b in ledger.read_local(args.ain):
            print(f"  #{b['index']:>3}  {b['ts']}  {b['event']:<22} {b.get('actor', '?')}")
    return 0 if ok else 1


def _cmd_prove(args) -> int:
    from . import onion
    challenge = onion.create_challenge(args.ain, args.onion)
    print("challenge created. Publish this string at:")
    print(f"  http://{args.onion.removesuffix('.onion')}.onion/.aida/proof")
    print(f"\n  {challenge}\n")
    input("press Enter when it is being served (10 min limit)... ")
    ok = onion.verify_ownership(args.ain)
    print("VERIFIED — id upgraded to REAL" if ok else "verification failed")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(prog="aida-id", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--session-dir", default="/run/aida/sessions")
    ap.add_argument("--db", default="/var/lib/aida/identity.db")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("keygen", help="create your member keypair")
    p.add_argument("--key", default="")
    p.add_argument("--passphrase", default="")
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=_cmd_keygen)

    p = sub.add_parser("issue-card", help="cut a self-signed portable card")
    p.add_argument("--key", default="")
    p.add_argument("--passphrase", default="")
    p.add_argument("--display-name", default="")
    p.add_argument("--ain", default="", help="grandfather an existing AIN")
    p.add_argument("--seq", type=int, default=0)
    p.add_argument("--ttl-days", type=int, default=90)
    p.add_argument("--out", default="card.json")
    p.set_defaults(fn=_cmd_issue_card)

    p = sub.add_parser("verify", help="verify a card or presentation offline")
    p.add_argument("file")
    p.add_argument("--allow", action="append", help="trusted issuer key (repeatable)")
    p.add_argument("--strict", action="store_true", help="require a key-derived AIN")
    p.set_defaults(fn=_cmd_verify)

    p = sub.add_parser("present", help="build a presentation to hand over")
    p.add_argument("card")
    p.add_argument("--key", default="")
    p.add_argument("--passphrase", default="")
    p.add_argument("--disclose", action="append",
                   help="optional card field to reveal (repeatable)")
    p.add_argument("--attach", action="append", help="attestation file (repeatable)")
    p.add_argument("--background", default="", help="issuer key whose art to wear")
    p.add_argument("--audience", default="")
    p.add_argument("--ttl-days", type=int, default=7)
    p.add_argument("--out", default="presentation.json")
    p.set_defaults(fn=_cmd_present)

    p = sub.add_parser("attest", help="sign a statement about a member")
    p.add_argument("card")
    p.add_argument("--key", required=True, help="this instance's private key")
    p.add_argument("--passphrase", default="")
    p.add_argument("--membership", default="")
    p.add_argument("--issuer-label", default="")
    p.add_argument("--home-rank", default="")
    p.add_argument("--home-trust", type=int, default=0)
    p.add_argument("--background-id", default="")
    p.add_argument("--background-sha256", default="")
    p.add_argument("--accent", default="")
    p.add_argument("--badge", default="")
    p.add_argument("--ttl-days", type=int, default=30)
    p.add_argument("--out", default="attestation.json")
    p.set_defaults(fn=_cmd_attest)

    p = sub.add_parser("import", help="take in a foreign card (grants nothing)")
    p.add_argument("file")
    p.add_argument("--attach", action="append")
    p.set_defaults(fn=_cmd_import)

    p = sub.add_parser("allow", help="add an issuer to this instance's allowlist")
    p.add_argument("issuer_key")
    p.add_argument("--label", default="")
    p.add_argument("--by", required=True, help="the human making this call")
    p.set_defaults(fn=_cmd_allow)

    p = sub.add_parser("new"); p.add_argument("username"); p.add_argument("--display-name", default=""); p.set_defaults(fn=_cmd_new)
    p = sub.add_parser("show"); p.add_argument("session_id", nargs="?"); p.set_defaults(fn=_cmd_show)
    p = sub.add_parser("card"); p.set_defaults(fn=_cmd_card)
    p = sub.add_parser("validate"); p.add_argument("ain"); p.set_defaults(fn=_cmd_validate)
    p = sub.add_parser("lookup"); p.add_argument("ain"); p.add_argument("--node", default="http://localhost:8421"); p.set_defaults(fn=_cmd_lookup)
    p = sub.add_parser("ledger"); p.add_argument("ain"); p.add_argument("--local", action="store_true"); p.set_defaults(fn=_cmd_ledger)
    p = sub.add_parser("prove"); p.add_argument("ain"); p.add_argument("onion"); p.set_defaults(fn=_cmd_prove)

    args = ap.parse_args()
    from . import keys

    try:
        return args.fn(args)
    except keys.CryptoUnavailable as exc:
        return _fail(str(exc))
    except (FileNotFoundError, ValueError) as exc:
        return _fail(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
