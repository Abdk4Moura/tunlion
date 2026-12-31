# UI review core

One review site for every client of a product, per build: all screens, what changed since the
previous build, comments pinned to a spot, approvals, and coverage. It knows nothing about
any product. Python 3.10+, standard library only.

## Capture bundle

A directory with PNG, SVG or WebP captures and `manifest.json`
(`schema/manifest-v2.schema.json`): the build (`sha`, `branch`, `time`), one entry per capture
(`id` like `client/area/screen`, `client`, `state`, `theme`, `size`, `file`, `owner`, `source`),
and `declared`, every screen id the client should have. A declared screen with no capture is
shown as missing. Optional per capture, all in the pixels of `file` where they are places:

- `formerly` `[id]` (at most 8, same client): ids the screen had before. At ingest, comments,
  approvals, the baseline and history move to the new id. An old id that the bundle still
  captures or declares is left alone.
- `anchors` `{key, box, frame?}`: elements, so a comment follows one when it moves.
- `links` `{box, kind, label, to?, note?, value?, frame?, motion?}`: what each control does.
  `kind` is `nav`, `overlay`, `inplace`, `close`, `back`, or `none` (with `note` saying why).
  `to` is a declared screen id. A box of zeros is a link with no visible control.
- `frames` `{file, offset}`: the views scrolled further down; `scrollBox`, the part that moves.
- `start`, `layer` (window depth), `sheet` `{kind, box}`, `twin` (same key, same screen in
  another state), `stateLabel`, `title`, `short` (the name shown under it), `thumb` (a small copy
  for the map and lists).

`clients` in the manifest gives presentation hints per client: `label`, `frame: "phone"`,
`statusBar`, `navBar`, `density`, `states` (their order), `subtitle`, `about` (for the help card).

`DATA/known.json` remembers every screen ever seen (`{client: {"id|theme": {since, state, owner,
title, source, size}}}`), which is how a screen that goes is still asked about builds later. A
store without it starts from each client's newest build. It outlives pruned builds, as
`comments.json`, `approvals.json` and `baseline.json` do.

The page draws the flow map, focus view and tap-through from `links`; a client without links
still lists and compares. `DATA/brand.svg` replaces the plain mark.

## Run

    bin/get-differ.sh                                  # odiff, for pixel diffs
    python3 -m reviewcore validate BUNDLE
    python3 -m reviewcore ingest --data DATA BUNDLE... # merges clients of the same sha
    python3 -m reviewcore serve --data DATA --host 127.0.0.1 --port 8080
    python3 -m reviewcore check --data DATA SHA        # 0 pass, 1 fail, 2 cannot tell
    python3 -m unittest discover -s tests

`DATA/config.json`: `keep` (builds kept), `clients` (expected every build), `approvers`
(whose approval passes the check, default `["owner"]`; each needs a token in `auth.json`), `threshold` (odiff, default 0).
`DATA/auth.json`: `{"<token>": {"name": "owner", "owner": true}}`. Without Pillow, raster
comments get no crop file; without odiff, changes are found by bytes and not highlighted.

## Rules

- Changed, new, removed and missing are relative to the newest earlier build that has that client.
  With none, a screen is `first`, not new. Pixel diffs are drawn at ingest.
- A screen is approved while its pixels are the ones an approver approved. Before any approval,
  the pixels first seen for the client count; screens added later need approval. An unapproved
  change stays unapproved in later builds.
- The check fails on an unapproved screen, a missing capture or an expected client that sent
  nothing (`--allow-missing` drops the last two).
- A screen that was in an earlier build and is gone is unapproved until an approval of its removal
  (the same call, naming the removed screen). Every screen ever seen is kept in `known.json`.
- An approval names one theme: the one the approver looked at.
- A capture may list `formerly`, the ids it had before: comments, approvals and history move to it.
- A comment follows its screen id and theme: same pixels keep the spot; an anchored element
  carries the pin with it; otherwise the pin keeps its relative position and is marked stale;
  a screen or element that is gone orphans it, saying which.

## API

JSON. Writes need `Content-Type: application/json` and an author: `Authorization: Bearer
<token>`, or without a token an `author` field (never the owner, never a token holder's name).
A comment is resolved by its author, by the screen's `owner` name or by the owner. Writers without
a token share limits on open comments, replies and approvals that do not count.

| | |
|---|---|
| `GET /api/builds`, `GET /api/builds/<id>?base=<id>` | builds with counts; one build's screens, against its previous build or `base` |
| `GET /api/builds/<id>/check?clients=a,b&allow_missing=1` | the release check |
| `POST`, `DELETE /api/builds/<id>/approvals` `{screen, theme}` | approve, revoke (`theme` may be left out to revoke all) |
| `GET /api/comments?build=&owner=` | comments, placed in that build |
| `GET /api/new?since=<seq>&owner=` | changed since a previous reply's `seq` |
| `POST /api/comments` `{build, screen, theme, x, y, rect?, text}` | pin, in capture pixels |
| `PATCH`, `DELETE /api/comments/<id>` `{text}` or `{resolved}` | |
| `POST /api/comments/<id>/replies`; `PATCH`, `DELETE .../replies/<rid>` | |
| `GET /api/export?owner=` | Markdown; also `DATA/COMMENTS.md` and `comments-by-owner/` |
| `POST /api/whoami` | the author this request would be recorded as |

The page signs in from a link ending `#key=<token>`.
