# Install on dovm (coordinator)

Beside android-mock, which stays: see "Not yet at parity" below. As root on dovm, with a
checkout or copy of `tools/review` from branch `work/review-tool`:

    R=/root/Projects/ui-review
    mkdir -p $R/review $R/data $R/incoming
    rsync -a tools/review/ $R/review/
    cp $R/review/deploy/config.json $R/data/
    # odiff (MIT): build-1's copy, after running core/bin/get-differ.sh there
    scp build-1:/var/tmp/review-tool/tree/tools/review/core/bin/node_modules/@odiff/linux-x64/odiff $R/odiff
    $R/odiff --version
    umask 077; python3 -c 'import json,secrets; print(json.dumps({secrets.token_urlsafe(24): {"name": "owner", "owner": True}, secrets.token_urlsafe(24): {"name": "skydive"}}, indent=1))' > $R/data/auth.json
    cp $R/review/deploy/ui-review*.{service,timer} ~/.config/systemd/user/
    systemctl --user daemon-reload
    systemctl --user enable --now ui-review.service ui-review-sync.timer
    curl -s http://198.19.146.231:5720/api/builds

Hand the owner `http://198.19.146.231:5720/#key=<owner token>` and Skydive its token
(`Authorization: Bearer <token>`). `python3-pil` gives comments their crop files.
To answer to a MagicDNS name too, add `--name <name>` to `ExecStart`.

On build-1, sync pulls `/work/builder/review-bundles/<id>/`, which `adapters/publish.sh` fills.

## android-mock comments

    systemctl --user stop ui-review
    python3 $R/review/adapters/android/migrate.py /root/Projects/android-mock $R/data
    systemctl --user start ui-review

Needs one ingested build. Old comments record no author; add `--author owner --owner` only if
the owner says they are theirs. `owners.json` needs git only for the source lines, not here.

## Not yet at parity: do not retire android-mock

Tap-through navigation of the phone, the flow map, the focus (what leads here) view, and
editing a reply from the page (the API has it).
