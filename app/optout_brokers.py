"""People-search brokers to opt out of, with the removal route for each.

Honesty note: opt-out URLs change. These shipped with Photophore and have not
been re-verified by this instance. The page says so. If a link is dead,
search "<broker name> opt out" and fix the entry here.

v1 makes no requests to brokers. Letters are generated here and the user
sends them. Verification fetches would be ledgered egress and are a later
option.
"""

BROKERS = [
    {
        "key": "whitepages",
        "name": "Whitepages",
        "url": "https://www.whitepages.com/support/opt-out",
        "method": "web form",
        "note": "Opt-out by name and state; removal can take up to 48 hours.",
    },
    {
        "key": "spokeo",
        "name": "Spokeo",
        "url": "https://www.spokeo.com/privacy/opt-out",
        "method": "web form",
        "note": "Needs email verification.",
    },
    {
        "key": "peoplefinders",
        "name": "PeopleFinders",
        "url": "https://www.peoplefinders.com/optout",
        "method": "web form",
        "note": "Part of the Owner.com network; check sibling sites too.",
    },
    {
        "key": "beenverified",
        "name": "BeenVerified",
        "url": "https://www.beenverified.com/privacy/opt-out",
        "method": "web form",
        "note": "",
    },
    {
        "key": "truthfinder",
        "name": "TruthFinder",
        "url": "https://www.truthfinder.com/opt-out/",
        "method": "web form",
        "note": "",
    },
    {
        "key": "radaris",
        "name": "Radaris",
        "url": "https://www.radaris.com/privacy/opt-out.html",
        "method": "web form",
        "note": "",
    },
    {
        "key": "intelius",
        "name": "Intelius network (411, Switchboard, SpyFly)",
        "url": "https://www.intelius.com/privacy/opt-out",
        "method": "web form",
        "note": "One request covers the Intelius network sites.",
    },
    {
        "key": "ussearch",
        "name": "USSearch",
        "url": "https://www.ussearch.com/privacy/opt-out/",
        "method": "web form",
        "note": "",
    },
    {
        "key": "fastpeoplesearch",
        "name": "FastPeopleSearch",
        "url": "https://www.fastpeoplesearch.com/removal",
        "method": "web form",
        "note": "Instant removal for most listings; no account needed.",
    },
    {
        "key": "zabasearch",
        "name": "Zabasearch",
        "url": "https://www.zabasearch.com/privacy/",
        "method": "web form",
        "note": "",
    },
]

STATUSES = ["todo", "sent", "confirmed", "declined"]

LETTER_TEMPLATE = """{date}

To the {broker_name} privacy team:

I request the deletion of all personal information you hold or license
about me, and notice to the third parties who received my information from
you in the last 12 months, consistent with Cal. Civ. Code § 1798.105 and
other applicable privacy laws.

The information about me in your records:

  Name: {full_name}
  Address: {address}, {city}, {state} {zip}
  Email: {email}
  Phone: {phone}
{notes_block}
Please also delete my information from any databases you license to third
parties, and confirm the deletion by email to {email}.

Thank you,
{full_name}
"""


def get_broker(key):
    for b in BROKERS:
        if b["key"] == key:
            return b
    return None


def build_letter(profile, broker_name):
    notes_block = ""
    if profile.get("notes"):
        notes_block = f"\n  Additional identifiers to search for: {profile['notes']}\n"
    from datetime import date

    return LETTER_TEMPLATE.format(
        date=date.today().isoformat(),
        broker_name=broker_name,
        full_name=profile.get("full_name") or "[your name]",
        address=profile.get("address") or "[street address]",
        city=profile.get("city") or "[city]",
        state=profile.get("state") or "[ST]",
        zip=profile.get("zip") or "[ZIP]",
        email=profile.get("email") or "[your email]",
        phone=profile.get("phone") or "[your phone]",
        notes_block=notes_block,
    )