# Install on dovm (coordinator)

The server runs as the unprivileged system user `uireview` under systemd hardening; only its
data folder is writable to it. Root's one job is to copy capture sets from build-1. As root,
with a copy of `tools/review` from branch `work/review-tool`:

    R=/srv/ui-review
    useradd --system --home-dir $R --shell /usr/sbin/nologin uireview
    install -d $R $R/review $R/incoming
    install -d -o uireview -g uireview -m 750 $R/data
    rsync -a tools/review/ $R/review/
    install -m 644 $R/review/deploy/config.json $R/review/deploy/brand.svg $R/data/
    npm install --prefix $R/bin odiff-bin@4.5.1        # MIT
    python3 -c 'import json,secrets; print(json.dumps({secrets.token_urlsafe(24): {"name": "owner", "owner": True}, secrets.token_urlsafe(24): {"name": "skydive"}}, indent=1))' | install -o uireview -g uireview -m 600 /dev/stdin $R/data/auth.json
    install -m 755 $R/review/deploy/sync.sh /usr/local/sbin/ui-review-sync
    install -m 644 $R/review/deploy/ui-review{,-sync}.service $R/review/deploy/ui-review-sync.timer /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now ui-review.service ui-review-sync.timer
    curl -s http://198.19.146.231:5720/api/builds

Hand the owner `http://dovm:5720/#key=<owner token>` and Skydive its token
(`Authorization: Bearer <token>`). `python3-pil` gives comments their crop files.

## Upgrading

Copy `review/`, `config.json`, `brand.svg`, the sync script and the units again, then restart.
Moving to capture contract 2 (links between screens) also needs the builds taken in under
contract 1 dropped once. Comments, approvals and keys stay.

    systemctl stop ui-review-sync.timer ui-review
    rm -rf /srv/ui-review/data/{builds,diff,baseline.json} /srv/ui-review/ingested
    systemctl start ui-review ui-review-sync.timer

Update `/usr/local/sbin/ui-review-sync` with the rest: a server still on contract 1 refuses the
sets now in `/work/builder/review-bundles`.

Screen ids may change between versions of an adapter. The new sets name the old ids (`formerly`),
so comments, approvals and baselines move at the first ingest: drop nothing by hand. Screens the
newest build no longer has show as removed until the owner approves that.

## android-mock comments

    systemctl stop ui-review
    runuser -u uireview -- env PYTHONPATH=/srv/ui-review/review/core python3 /srv/ui-review/review/adapters/android/migrate.py COPY_OF_ANDROID_MOCK /srv/ui-review/data
    systemctl start ui-review

`COPY_OF_ANDROID_MOCK` is a copy of `/root/Projects/android-mock` that `uireview` can read. Needs
one ingested build. Old comments record no author; add `--author owner --owner` only if the
owner says they are theirs.

Retire android-mock only once `PARITY.md` is checked off.

## Publishing on build-1 (no root)

One set for each new `work/fresh-mesh` head, checked every ten minutes by user units of
`builder` (linger is on):

    install -D -m 755 tools/review/adapters/autopublish.sh /work/builder/agents/review-publish/autopublish.sh
    install -D -m 644 -t ~/.config/systemd/user tools/review/deploy/ui-review-publish.{service,timer}
    echo "REVIEW_ORIGIN=$(git remote get-url origin)" > /work/builder/agents/review-publish/env
    systemctl --user daemon-reload && systemctl --user enable --now ui-review-publish.timer
    journalctl --user -u ui-review-publish -f
