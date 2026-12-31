# tunlion UI review

`core/` is the generic tool (own README and tests, no tunlion code). `adapters/` turns each
tunlion client into capture bundles; `deploy/` puts the server on dovm.

| Client | Adapter | Screens declared by |
|---|---|---|
| desktop | `adapters/desktop/bundle.py` runs `desktop/scripts/render-all.sh` | the renderer's `--states` |
| android | `adapters/android/bundle.py` converts a mockup crawl bundle | the app's `Screen` enum and the phone states |
| web | `adapters/web/bundle.py`: the real component with fixture states | the list in `web/capture.cjs` |
| cli | `adapters/cli/bundle.py`: flows in a private tmux, as SVG | the binary's `--help`, and `FLOWS` |

`adapters/publish.sh` runs all four for one commit; `adapters/owners.json` says which lane owns
which screens; `adapters/release-check.sh <sha>` is the gate a release can require.

An agent reads only its own comments:

    curl -s 'http://198.19.146.231:5720/api/export?owner=android-ui'

and answers with `curl -H 'Content-Type: application/json' -d '{"author":"<you>","text":"..."}'
http://198.19.146.231:5720/api/comments/<id>/replies`.

A phone screen's id is its state and the name the app tags its window with (`screen:<route>/<name>`,
`screenTag` in `ReviewHook.kt`), so neither rewording nor the crawl's order moves it. Missing means
a route of the app that no state reached, or a phone state with no capture. A screen that was there
and is gone fails the release check until its removal is approved.
