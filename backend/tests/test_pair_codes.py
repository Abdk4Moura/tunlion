"""V2 pairing tests: nameplate-only allocation, burn-on-claim, gate verifications.

These exist because the v2-only cutover (Decision #1) removed the server's
word-minting path. The server now only allocates/matches numeric nameplates;
the password NEVER reaches the server (relay-blind). Every test here guards a
security property of the PAKE v2 protocol.

Run:  python -m unittest backend.tests.test_pair_codes
"""
import io
import json as _json
import os
import re
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from pathlib import Path
from threading import Barrier

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import signaling  # noqa: E402

# Reference client-side wordlist (mirrors pake/words.rs + words.js).
# Used only for leak-checking: the server must NEVER see any of these.
# The words live client-side and the server never mints or receives them.
_PAKE_ADJ = frozenset([
    "amber",
    "bold",
    "brave",
    "brisk",
    "calm",
    "cheery",
    "chill",
    "civil",
    "clever",
    "cosy",
    "crisp",
    "daring",
    "deft",
    "dewy",
    "eager",
    "early",
    "fancy",
    "fiery",
    "fleet",
    "fond",
    "frank",
    "free",
    "fresh",
    "gentle",
    "giddy",
    "glad",
    "golden",
    "grand",
    "happy",
    "hardy",
    "hasty",
    "honest",
    "humble",
    "jolly",
    "keen",
    "kind",
    "lively",
    "loyal",
    "lucky",
    "lunar",
    "mellow",
    "merry",
    "mighty",
    "misty",
    "neat",
    "noble",
    "perky",
    "plucky",
    "polar",
    "proud",
    "quick",
    "quiet",
    "rapid",
    "rosy",
    "royal",
    "shiny",
    "snappy",
    "solid",
    "spry",
    "stout",
    "sunny",
    "tidy",
    "witty",
    "able",
    "actual",
    "adept",
    "agile",
    "alert",
    "aloft",
    "ample",
    "apt",
    "ardent",
    "avid",
    "aware",
    "basic",
    "blithe",
    "bonny",
    "bouncy",
    "breezy",
    "bright",
    "bubbly",
    "buxom",
    "candid",
    "chunky",
    "classy",
    "comfy",
    "comic",
    "composed",
    "cordial",
    "craggy",
    "cuddly",
    "curly",
    "dainty",
    "dapper",
    "dazzling",
    "decent",
    "dense",
    "distant",
    "dopey",
    "drowsy",
    "dry",
    "elegant",
    "elite",
    "faint",
    "feeble",
    "festive",
    "fickle",
    "flaky",
    "flimsy",
    "fluffy",
    "foamy",
    "focused",
    "frosty",
    "frothy",
    "frugal",
    "furry",
    "fuzzy",
    "gaudy",
    "gawky",
    "genuine",
    "giant",
    "gifted",
    "gleaming",
    "gloomy",
    "glossy",
    "glum",
    "grainy",
    "greedy",
    "green",
    "grimy",
    "gritty",
    "groggy",
    "groovy",
    "grouchy",
    "grumpy",
    "gusty",
    "hairy",
    "hale",
    "handy",
    "hearty",
    "hefty",
    "hip",
    "hoarse",
    "icy",
    "ideal",
    "idle",
    "jazzy",
    "jovial",
    "joyful",
    "keenly",
    "kooky",
    "lanky",
    "lax",
    "leafy",
    "lean",
    "leery",
    "legal",
    "light",
    "limber",
    "lime",
    "limp",
    "livid",
    "lofty",
    "loose",
    "lousy",
    "lucid",
    "lumpy",
    "lurid",
    "lush",
    "lusty",
    "mad",
    "major",
    "mangy",
    "manic",
    "mere",
    "messy",
    "mild",
    "milky",
    "minimal",
    "minor",
    "mint",
    "mod",
    "moist",
    "moody",
    "muddy",
    "muggy",
    "mundane",
    "murky",
    "mushy",
    "musty",
    "mute",
    "narrow",
    "nasty",
    "naughty",
    "nervy",
    "nimble",
    "nippy",
    "noisy",
    "nosy",
    "novel",
    "oily",
    "ornate",
    "pale",
    "palmy",
    "peppy",
    "pesky",
    "petite",
    "picky",
    "pithy",
    "placid",
    "plump",
    "plush",
    "poised",
    "presto",
    "prim",
    "prime",
    "prompt",
    "pure",
    "quirky",
    "ragged",
    "randy",
    "rash",
    "raw",
    "ready",
    "remote",
    "ridged",
    "right",
    "rigid",
    "ripe",
    "risky",
    "ritzy",
    "robust",
    "rocky",
    "roomy",
    "rough",
    "round",
    "rowdy",
    "rude",
    "rustic",
    "rusty",
    "sandy",
    "saucy",
    "savvy",
    "sharp",
    "sheer",
    "shifty",
    "short",
    "showy",
    "shrewd",
    "shy",
    "silken",
    "silky",
    "silly",
    "sleek",
    "sleepy",
    "slender",
])
_PAKE_ANIMAL = frozenset([
    "otter",
    "panda",
    "falcon",
    "lynx",
    "koala",
    "heron",
    "fox",
    "ibex",
    "marten",
    "tapir",
    "badger",
    "beaver",
    "bison",
    "bongo",
    "camel",
    "civet",
    "condor",
    "crane",
    "dingo",
    "dove",
    "eland",
    "ermine",
    "ferret",
    "finch",
    "gecko",
    "gibbon",
    "hare",
    "hawk",
    "hyrax",
    "jackal",
    "kestrel",
    "kiwi",
    "lemur",
    "llama",
    "macaw",
    "magpie",
    "mole",
    "moose",
    "murre",
    "newt",
    "ocelot",
    "okapi",
    "oriole",
    "osprey",
    "owl",
    "pika",
    "plover",
    "puffin",
    "quokka",
    "rabbit",
    "raven",
    "robin",
    "seal",
    "shrew",
    "skink",
    "sparrow",
    "stoat",
    "swan",
    "tern",
    "toucan",
    "vole",
    "wombat",
    "wren",
    "zebra",
    "aardvark",
    "agouti",
    "akita",
    "alpaca",
    "anchovy",
    "antelope",
    "armadillo",
    "baboon",
    "barracuda",
    "basilisk",
    "bass",
    "bat",
    "beagle",
    "bee",
    "bengal",
    "blenny",
    "boar",
    "bobcat",
    "bonobo",
    "bonito",
    "boxer",
    "bronco",
    "budgie",
    "buffalo",
    "bulldog",
    "bullfrog",
    "bunting",
    "burro",
    "butterfly",
    "buzzard",
    "calf",
    "canary",
    "capybara",
    "caribou",
    "carp",
    "catbird",
    "catfish",
    "chameleon",
    "cheetah",
    "chickadee",
    "chihuahua",
    "chipmunk",
    "chow",
    "cicada",
    "clam",
    "clownfish",
    "cobra",
    "cockatoo",
    "collie",
    "conch",
    "coot",
    "corgi",
    "cormorant",
    "cougar",
    "cowbird",
    "coyote",
    "crab",
    "crayfish",
    "cricket",
    "crow",
    "cuckoo",
    "curlew",
    "cuttle",
    "dachshund",
    "damsel",
    "darter",
    "deer",
    "devil",
    "dhole",
    "dikdik",
    "dipper",
    "doberman",
    "dogfish",
    "dolphin",
    "donkey",
    "dormouse",
    "dragonfly",
    "drake",
    "dunlin",
    "eagle",
    "echidna",
    "eel",
    "egret",
    "elephant",
    "elk",
    "emu",
    "fallow",
    "fennec",
    "firefly",
    "flamingo",
    "flounder",
    "fossa",
    "frog",
    "gar",
    "gazelle",
    "gerbil",
    "giraffe",
    "gnat",
    "gnu",
    "goat",
    "goldfinch",
    "goose",
    "gopher",
    "gorilla",
    "gosling",
    "greyhound",
    "grouse",
    "gull",
    "guppy",
    "hamster",
    "hedgehog",
    "hen",
    "hermit",
    "hippo",
    "hornet",
    "horse",
    "hound",
    "hummingbird",
    "hyena",
    "iguana",
    "impala",
    "jackrabbit",
    "jaguar",
    "jay",
    "jellyfish",
    "jerboa",
    "junco",
    "kakapo",
    "kangaroo",
    "katydid",
    "kingfisher",
    "kinkajou",
    "kite",
    "kitten",
    "koi",
    "krill",
    "lab",
    "ladybug",
    "lamb",
    "lamprey",
    "lemming",
    "leopard",
    "liger",
    "lion",
    "lizard",
    "lobster",
    "locust",
    "loon",
    "loris",
    "louse",
    "macaque",
    "mackerel",
    "maggot",
    "mallard",
    "maltese",
    "manatee",
    "mandrill",
    "manta",
    "mare",
    "marmoset",
    "marmot",
    "mastiff",
    "meerkat",
    "mink",
    "minnow",
    "monarch",
    "mongoose",
    "monkey",
    "moth",
    "mouse",
    "mule",
    "muskox",
    "mussel",
    "mustang",
    "narwhal",
    "nautilus",
    "nightjar",
    "numbat",
    "nuthatch",
    "octopus",
    "olm",
    "opossum",
    "orangutan",
    "orca",
    "oryx",
    "ostrich",
    "ox",
    "oyster",
    "panther",
    "parrot",
    "partridge",
    "peacock",
])
_PAKE_WORDS = _PAKE_ADJ | _PAKE_ANIMAL | {
    "azure", "cobalt", "coral", "crimson", "emerald", "hazel", "indigo",
    "ivory", "jade", "lilac", "olive", "rose", "ruby", "scarlet", "teal", "violet",
}


# A random identifier the server fills in (a socket id, a generation): 8
# to 32 URL-safe base64 characters with at least one capital letter. A
# random id can contain a short word ("ox", "gnu") by chance; the leak check
# used to look inside them and failed a few percent of clean runs.
#
# Ids are masked by SHAPE, never by field name, so a code written into a
# field such as `sid` is still caught. A string of that shape is not masked
# if any word-shaped run of 4 or more letters in it (lowercase, Capitalized
# or ALL CAPS, so "BraveOtter" is read as "Brave" and "Otter") is a code
# word or two run together: "BraveOtter5151", "Brave_Otter_5151" and
# "Brave-Otter-5151" are all checked. Random mixed case ("RaPid") is not
# word-shaped, which keeps chance matches in random ids rare.
_RANDOM_ID = re.compile(r"^(?=[A-Za-z0-9_-]*[A-Z])[A-Za-z0-9_-]{8,32}$")


def _without_random_ids(v):
    """`v` with every string that has a random id's shape masked, at any
    depth and under any key."""
    if isinstance(v, dict):
        return {k: _without_random_ids(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_without_random_ids(x) for x in v]
    if isinstance(v, str) and _RANDOM_ID.match(v) and not any(
        _code_word(w) for w in re.findall(r"[A-Z]{4,}(?![a-z])|[A-Z][a-z]{3,}|[a-z]{4,}", v)
    ):
        return "<id>"
    return v


def _code_word(run):
    """The code word(s) a run of letters is, in any case: one word, or two run
    together ("braveotter"); None for anything else."""
    run = run.lower()
    if not run.isalpha():
        return None
    if run in _PAKE_WORDS:
        return repr(run)
    for k in range(2, len(run) - 1):
        if run[:k] in _PAKE_WORDS and run[k:] in _PAKE_WORDS:
            return f"{run[:k]!r}+{run[k:]!r}"
    return None


def _server_view(log, *event_lists):
    """What the server saw: each TEL record and each event with the random
    ids masked; any other log line as is."""
    out = []
    for line in log.splitlines():
        if line.startswith("TEL "):
            try:
                out.append(_json.dumps(_without_random_ids(_json.loads(line[4:]))))
                continue
            except ValueError:
                pass
        out.append(line)
    for evs in event_lists:
        out.append(_json.dumps(_without_random_ids(evs)))
    return "\n".join(out)


def _leaked_words(text):
    """Every code word in `text`, in any case: as a whole word (not inside a
    longer run of letters), or two code words run together ("braveotter").
    Each with what surrounds it, so a real leak prints what matched."""
    hits = []

    def show(m):
        return text[max(0, m.start() - 30):m.end() + 30]

    for m in re.finditer(r"[A-Za-z]+", text):
        word = _code_word(m.group(0))
        if word:
            hits.append(f"{word} in {show(m)!r}")
    return hits


class LeakCheck(unittest.TestCase):
    """The leak check itself must be able to fail: a code's words are found in
    an event or a TEL record, in any case, joined, or written into a field
    such as `sid`; a random id that happens to contain a word is not.

    Residual false positives: a random 20-character id with a word-shaped
    run of 4 or more letters that happens to be a code word is left unmasked
    and flagged. Measured offline over 100,000 random 20-character ids
    (two seeds): 1, so about 1 in 15,000 runs of test_v2_claim_relay_blind
    (about 6 ids each)."""

    def test_words_are_found_and_random_ids_are_not(self):
        leak = _server_view('TEL {"ev":"pair-claim","code":"brave-otter-314","sid":"x"}', [])
        self.assertTrue(any("'otter'" in h for h in _leaked_words(leak)), _leaked_words(leak))
        evs = [{"name": "pair-ok", "args": [{"note": "swift ox"}]}]
        self.assertTrue(_leaked_words(_server_view("", evs)))
        self.assertTrue(_leaked_words(_server_view("", [{"args": [{"n": "Brave-Otter"}]}])), "any case")
        self.assertTrue(_leaked_words(_server_view("", [{"args": [{"n": "braveotter"}]}])), "joined")
        self.assertTrue(_leaked_words(_server_view('TEL {"ev":"join","sid":"brave-otter-5151"}', [])), "in an id field")
        for written in ("BraveOtter5151", "Brave_Otter_5151", "Brave-Otter-5151"):
            view = _server_view("", [{"name": "pair-ok", "args": [{"sid": written}]}])
            self.assertTrue(_leaked_words(view), f"{written} in an id field")
        quiet = _server_view('TEL {"ev":"join","sid":"8N0PHboxV3BnBAAAA","gen":"oxA_C35j8"}',
                             [{"name": "pair-used", "args": [{"creator": "_onaLVhSgnuYlLu0AAAA"}]}])
        self.assertEqual(_leaked_words(quiet), [])


class PakeV2Nameplate(unittest.TestCase):
    """L1-a: v2-only nameplate allocation. The server only sees the numeric
    nameplate and NEVER the password words."""

    def _server(self):
        from flask import Flask
        from flask_socketio import SocketIO
        app = Flask(__name__)
        sio = SocketIO(app, async_mode="threading")
        import os
        os.environ["FIL_CLAIM_LIMIT"] = "1000000"
        signaling.register(sio, signaling._MemRegistry())
        return app, sio

    def test_v2_create_allocates_nameplate_no_words(self):
        app, sio = self._server()
        c = sio.test_client(app)
        c.get_received()
        c.emit("join", {"room": "solo-x", "name": "a", "uid": "ua"})
        c.get_received()
        c.emit("pair-create", {"nameplate": "4242", "v": 2})
        evs = [e for e in c.get_received()]
        names = {e["name"] for e in evs}
        self.assertIn("pair-ok", names, f"v2 create must ack pair-ok, got {names}")
        ok = next(e for e in evs if e["name"] == "pair-ok")["args"][0]
        self.assertEqual(ok["nameplate"], "4242")
        self.assertNotIn("code", ok, "v2 ack must not echo any code/words")

    def test_v2_create_rejects_words_in_nameplate(self):
        app, sio = self._server()
        c = sio.test_client(app)
        c.get_received()
        c.emit("join", {"room": "solo-y", "name": "a", "uid": "ua"})
        c.get_received()
        c.emit("pair-create", {"nameplate": "brave-otter-314", "v": 2})
        errs = [e["args"][0]["error"] for e in c.get_received() if e["name"] == "pair-error"]
        self.assertEqual(errs, ["bad-nameplate"], "non-numeric nameplate must be refused")

    def test_v2_claim_relay_blind(self):
        """Gate #2 foundation (ledger NEGATIVE rule): across a full v2 create+claim
        the WORDS never reach the server in any received event or TEL telemetry."""
        app, sio = self._server()
        buf = io.StringIO()
        with redirect_stdout(buf):
            creator = sio.test_client(app)
            creator.get_received()
            creator.emit("join", {"room": "solo-z", "name": "creator", "uid": "uc"})
            creator.get_received()
            creator.emit("pair-create", {"nameplate": "5151", "v": 2})
            creator_evs = creator.get_received()

            claimer = sio.test_client(app)
            claimer.get_received()
            claimer.emit("join", {"room": "claimer-solo", "name": "claimer", "uid": "uk"})
            claimer.get_received()
            claimer.emit("pair-claim", {"nameplate": "5151", "v": 2})
            claimer_evs = claimer.get_received()
            creator_evs2 = creator.get_received()

        creator_evs = creator_evs + creator_evs2
        cl_names = [e["name"] for e in claimer_evs]
        self.assertIn("pair-matched", cl_names, f"claimer should be matched, got {cl_names}")
        self.assertIn("pair-used", {e["name"] for e in creator_evs}, "creator told code was used")

        server_saw = _server_view(buf.getvalue(), creator_evs, claimer_evs)
        leaked = _leaked_words(server_saw)
        self.assertEqual(leaked, [], "PASSWORD LEAKED to the server:\n" + "\n".join(leaked))
        self.assertNotRegex(server_saw, r"[a-z]{3,10}-[a-z]{3,10}-[0-9]{3,5}",
                            "a full minted code (words+nameplate) leaked server-side")

    def test_v2_burn_once(self):
        app, sio = self._server()
        creator = sio.test_client(app)
        creator.get_received()
        creator.emit("join", {"room": "rs", "name": "creator", "uid": "uc"})
        creator.get_received()
        creator.emit("pair-create", {"nameplate": "6262", "v": 2})
        creator.get_received()
        a = sio.test_client(app); a.get_received()
        a.emit("join", {"room": "as", "name": "a", "uid": "ua"}); a.get_received()
        a.emit("pair-claim", {"nameplate": "6262", "v": 2})
        self.assertIn("pair-matched", {e["name"] for e in a.get_received()})
        b = sio.test_client(app); b.get_received()
        b.emit("join", {"room": "bs", "name": "b", "uid": "ub"}); b.get_received()
        b.emit("pair-claim", {"nameplate": "6262", "v": 2})
        errs = [e["args"][0]["error"] for e in b.get_received() if e["name"] == "pair-error"]
        self.assertEqual(errs, ["invalid"], "a burned nameplate must not re-match")

    def test_duplicate_claim_replays_only_to_the_winning_attempt(self):
        app, sio = self._server()
        creator = sio.test_client(app)
        creator.emit("join", {"room": "host", "name": "creator", "uid": "uc"})
        creator.emit("pair-create", {"nameplate": "6262", "v": 2})
        creator.get_received()
        claimer = sio.test_client(app)
        claimer.emit("join", {"room": "guest", "name": "claimer", "uid": "uk", "gen": "g1"})
        token = next(e["args"][0]["token"] for e in claimer.get_received() if e["name"] == "welcome")
        claim = {"nameplate": "6262", "v": 2, "id": "12345678-9abc-4def-8123-456789abcdef",
                 "token": token, "gen": "g1"}
        unjoined = sio.test_client(app)
        unjoined.emit("pair-claim", claim)
        self.assertEqual([e["args"][0]["why"] for e in unjoined.get_received() if e["name"] == "pair-error"], ["not-joined"])
        claimer.emit("pair-claim", claim)
        first = [e["args"][0] for e in claimer.get_received() if e["name"] == "pair-matched"]
        self.assertEqual(len(first), 1)
        self.assertEqual([e["name"] for e in creator.get_received()], ["pair-used"])

        # A fresh socket for the same page generation can still recover its match.
        claimer.disconnect()
        claimer = sio.test_client(app)
        claimer.emit("join", {"room": "guest", "name": "claimer", "uid": "uk", "gen": "g1", "token": token})
        claimer.get_received()
        claimer.emit("pair-claim", claim)
        self.assertEqual([e["args"][0] for e in claimer.get_received() if e["name"] == "pair-matched"], first)
        self.assertEqual(creator.get_received(), [])

        # An independently submitted code is not a replay, even on the same socket.
        claimer.emit("pair-claim", {**claim, "id": "abcdef12-3456-4abc-8123-456789abcdef"})
        self.assertEqual([e["args"][0]["why"] for e in claimer.get_received() if e["name"] == "pair-error"], ["already-used"])

    def test_claim_during_creator_room_transition_does_not_consume_code(self):
        app, sio = self._server()
        creator = sio.test_client(app)
        creator.emit("join", {"room": "host", "name": "creator", "uid": "uc"})
        creator.emit("pair-create", {"nameplate": "6262", "v": 2})
        creator.emit("leave", {})
        creator.get_received()
        claimer = sio.test_client(app)
        claimer.emit("join", {"room": "guest", "name": "claimer", "uid": "uk"})
        claimer.get_received()
        claim = {"nameplate": "6262", "v": 2}
        claimer.emit("pair-claim", claim)
        self.assertEqual([e["args"][0]["why"] for e in claimer.get_received() if e["name"] == "pair-error"], ["sender-gone"])
        creator.emit("join", {"room": "host", "name": "creator", "uid": "uc"})
        claimer.emit("pair-claim", claim)
        self.assertIn("pair-matched", [e["name"] for e in claimer.get_received()])

    def test_v1_refused(self):
        """Decision #1: non-v2 clients receive 'update-required'."""
        app, sio = self._server()
        c = sio.test_client(app)
        c.get_received()
        c.emit("pair-create", {"code": "brave-otter-123"})
        errs_cr = [e["args"][0] for e in c.get_received() if e["name"] == "pair-error"]
        self.assertTrue(any(e.get("error") == "update-required" for e in errs_cr),
                        f"v1 create must be refused, got {errs_cr}")
        d = sio.test_client(app)
        d.get_received()
        d.emit("pair-claim", {"code": "brave-otter-123"})
        errs_cl = [e["args"][0] for e in d.get_received() if e["name"] == "pair-error"]
        self.assertTrue(any(e.get("error") == "update-required" for e in errs_cl),
                        f"v1 claim must be refused, got {errs_cl}")


class Gate3BurnAndNoRetry(unittest.TestCase):
    """Gate #3 (burn-on-claim + no-retry): THE load-bearing dependency. A wrong
    password / confirmation MUST consume the nameplate and force the
    creator to re-mint fresh words, never retry the same code. The single-online-
    guess bound rests entirely on this."""

    def _server(self):
        from flask import Flask
        from flask_socketio import SocketIO
        app = Flask(__name__)
        sio = SocketIO(app, async_mode="threading")
        import os
        os.environ["FIL_CLAIM_LIMIT"] = "1000000"
        signaling.register(sio, signaling._MemRegistry())
        return app, sio

    def test_burn_after_claim_forces_re_mint(self):
        """A claimed nameplate is consumed atomically. After the first claim,
        any attempt to claim the SAME nameplate returns 'invalid'. The creator
        must re-mint a FRESH nameplate and re-run pair-create."""
        app, sio = self._server()
        # Creator mints a nameplate locally and creates it on the server.
        creator = sio.test_client(app)
        creator.get_received()
        creator.emit("join", {"room": "solo-g3", "name": "creator", "uid": "uc"})
        creator.get_received()
        creator.emit("pair-create", {"nameplate": "777", "v": 2})
        cr_evs = creator.get_received()
        self.assertIn("pair-ok", {e["name"] for e in cr_evs}, "nameplate allocated")

        # FIRST claim: must succeed (consume the nameplate atomically).
        claimer = sio.test_client(app)
        claimer.get_received()
        claimer.emit("join", {"room": "cl-g3", "name": "claimer", "uid": "uk"})
        claimer.get_received()
        claimer.emit("pair-claim", {"nameplate": "777", "v": 2})
        cl_evs = claimer.get_received()
        self.assertIn("pair-matched", {e["name"] for e in cl_evs},
                      "first claim must match (nameplate consumed)")
        # Creator is notified that the code was used.
        cr_evs2 = creator.get_received()
        self.assertTrue(any(e["name"] == "pair-used" for e in cr_evs2),
                        "creator must be told pair-used")

        # SECOND claim (same nameplate): MUST fail with 'invalid'.
        # This proves the burn: a wrong-password claimer that retries the same
        # code would find it already consumed.
        claimer2 = sio.test_client(app)
        claimer2.get_received()
        claimer2.emit("join", {"room": "cl2-g3", "name": "claimer2", "uid": "u2"})
        claimer2.get_received()
        claimer2.emit("pair-claim", {"nameplate": "777", "v": 2})
        errs = [e["args"][0]["error"] for e in claimer2.get_received() if e["name"] == "pair-error"]
        self.assertEqual(errs, ["invalid"],
                        "Gate #3 BROKEN: burned nameplate still matchable; a wrong guesser could retry")

        # Creator re-mints FRESH nameplate. This MUST succeed (the old one is burned).
        creator.emit("pair-create", {"nameplate": "888", "v": 2})
        re_evs = creator.get_received()
        self.assertIn("pair-ok", {e["name"] for e in re_evs},
                      "Gate #3: re-mint with a fresh nameplate must succeed")

    def test_nameplate_collision_is_retryable(self):
        """A nameplate collision (unlikely but possible under 900 slots) is NOT
        a burn: the server returns 'taken', the creator re-mints, and the
        second attempt succeeds."""
        app, sio = self._server()
        a = sio.test_client(app); a.get_received()
        a.emit("join", {"room": "sa", "name": "a", "uid": "ua"}); a.get_received()
        a.emit("pair-create", {"nameplate": "101", "v": 2})
        a.get_received()
        # Second creator tries the same nameplate: collision.
        b = sio.test_client(app); b.get_received()
        b.emit("join", {"room": "sb", "name": "b", "uid": "ub"}); b.get_received()
        b.emit("pair-create", {"nameplate": "101", "v": 2})
        errs = [e["args"][0]["error"] for e in b.get_received() if e["name"] == "pair-error"]
        self.assertEqual(errs, ["taken"], "collision must return 'taken' (retryable)")
        # Re-mint with fresh nameplate: success.
        b.emit("pair-create", {"nameplate": "102", "v": 2})
        ok = [e for e in b.get_received() if e["name"] == "pair-ok"]
        self.assertTrue(ok, "re-mint after collision must succeed")


class NameplateNormalization(unittest.TestCase):
    def test_nameplate_regex_accepts_3_to_5_digits(self):
        pat = signaling._NAMEPLATE_RE
        self.assertTrue(pat.match("123"))
        self.assertTrue(pat.match("9999"))
        self.assertTrue(pat.match("10000"))
        self.assertFalse(pat.match("12"))
        self.assertFalse(pat.match("123456"))
        self.assertFalse(pat.match("abc"))
        self.assertFalse(pat.match("12a"))

    def test_norm_code(self):
        self.assertEqual(signaling._norm_code("  Brave  Otter 123 "), "brave-otter-123")
        self.assertEqual(signaling._norm_code("CLEVER-LYNX-63!"), "clever-lynx-63")
        self.assertEqual(signaling._norm_code(None), "")
        self.assertEqual(len(signaling._norm_code("x" * 500)), 48)


def _check_registry_claim(test, reg, code, sid, room):
    test.assertTrue(reg.pair_create(code, sid))
    test.assertEqual(reg.pair_claim(code, "first"), ("sender-gone", None, None))
    reg.add(sid, room, "creator")
    start = Barrier(2)

    def claim(owner):
        start.wait()
        return reg.pair_claim(code, owner)

    owners = ("first", "second")
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = dict(zip(owners, pool.map(claim, owners)))
    test.assertCountEqual(results.values(), [("matched", sid, room), ("already-used", None, None)])
    winner = next(owner for owner, result in results.items() if result[0] == "matched")
    test.assertEqual(reg.pair_claim(code, winner, allowed=False), ("replay", sid, room))
    test.assertFalse(reg.pair_create(code, sid))


class ClaimRegistryParity(unittest.TestCase):
    def test_memory_registry_burn_once_atomic(self):
        _check_registry_claim(self, signaling._MemRegistry(), "333", "sid-a", "host")

    @unittest.skipUnless(os.environ.get("FIL_TEST_REDIS_URL"), "real Redis required for Lua")
    def test_redis_registry_burn_once_atomic(self):
        from uuid import uuid4

        ident = uuid4().hex
        reg = signaling._RedisRegistry(os.environ["FIL_TEST_REDIS_URL"])
        code = f"test-{ident}"
        self.addCleanup(reg.r.delete, f"filament:pair:{code}", f"filament:pair-receipt:{code}", reg._rk(ident))
        self.addCleanup(reg.remove, ident)
        _check_registry_claim(self, reg, code, ident, ident)

    def test_memory_registry_unclaimed_expiry(self):
        reg = signaling._MemRegistry()
        reg.add("sid-a", "host", "creator")
        self.assertTrue(reg.pair_create("333", "sid-a", ttl=0))
        self.assertEqual(reg.pair_claim("333", "winner"), ("unknown", None, None))
        self.assertTrue(reg.pair_create("333", "sid-a"))


if __name__ == "__main__":
    unittest.main()
