# Tunlion privacy statement

Effective date: 2027-01-01

## What tunlion is

Tunlion connects your own devices (and people you invite) to each other: file transfer, remote shell, port forwarding and mounts. It is an open-source command-line tool, desktop app, Android app and browser app. There are no accounts. You do not sign up, and we do not ask for your email, phone number or real name.

Your data travels directly between your devices. Our servers only help devices find each other, and relay encrypted traffic when a direct path is impossible.

## What our servers see

We run two kinds of server. You can replace both with your own (see Self-hosting).

**The signaling server** (`api.tunlion.autumated.com`) introduces devices to each other. To do that it receives:

- **Your IP address.** It is used to rate-limit abuse and, in the browser app, to group devices on the same network ("people near you") through a hashed room name. The signaling server's own logs do not record it.
- **Your device name.** This is the name you set, or your computer's hostname if you did not set one. It is shown to devices you connect to.
- **Random identifiers:** a per-install id, a session token, and short-lived connection ids.
- **Presence channels.** These are one-way hashes derived from secrets your devices share. The server can tell that two connections belong together, but it cannot turn a hash back into a key.
- **Connection setup messages** (WebRTC SDP and ICE candidates, and the direct-connection candidate list). These include your devices' local and public IP addresses and ports. They pass through the server unencrypted. They are not secret, and they cannot be used to read or hijack your traffic, because every link is authenticated end to end afterwards.
- **Pairing codes.** Only the numeric part of a code such as `clever-lynx-63` reaches the server. The words are the password and never leave your device.
- **Connection diagnostics, on unless you turn them off.** The CLI and desktop app send them from the first connection unless you turn them off. `tunlion setup` at a terminal asks once ("Send connection diagnostics to help fix failures?", default yes); joining a mesh, pairing with a code and setup without a terminal do not ask. You can turn them off any time with `tunlion set telemetry off` or the desktop app's Settings. When it is on, they send a small diagnostic report each time they set up a shell, forward, mount or similar link. The report contains:
  - the stage reached and how long each stage took;
  - whether the link is local, direct or relayed;
  - a failure reason if setup failed;
  - a short hash identifying the pairing.

  The browser app works the same way: it sends them unless you turn off "Send connection diagnostics" on its Devices screen, and when on it also includes your browser's user-agent string and, in a report you send from its diagnostics panel, your screen size and pixel ratio, network type (for example wifi or cellular), estimated bandwidth and round-trip time. Peers in these reports appear only as short hashes. Neither the app nor the CLI includes file names, file contents, device names or keys. These reports go to whichever server you use.

**STUN servers** tell a device its public address so it can find a direct path. Our servers do not choose them: each device asks the STUN servers in its own list. The list starts with Google's public server (`stun.l.google.com`); setup asks whether to keep it ("Use Google's public STUN server to find direct paths?", default yes), and you can add, remove or empty the list with `tunlion set stun` or in the desktop app's Settings. A STUN server sees your device's public IP address when it is asked. With an empty list, devices still connect, through a relay when no direct path is found. The browser app uses Google's STUN server.

**The relay (TURN) servers** carry traffic only when two devices cannot reach each other directly. We run one (`turn.tunlion.autumated.com`) and also hand out Cloudflare's relay. A relay sees both devices' IP addresses and the amount of traffic. The traffic itself is end-to-end encrypted, so a relay cannot read it. If one of your devices is your exit node and the link to it goes through a relay, all of that device's internet traffic passes through the relay, still end-to-end encrypted.

**What the servers never see:** your files, your shell sessions, forwarded traffic, the contents of mounts, your access rules and history, and your private keys. All of that is encrypted end to end between your devices. Browser links use WebRTC (DTLS) plus a second post-quantum layer (ML-KEM-768 with ChaCha20-Poly1305). Device-to-device links use QUIC (TLS 1.3 with hybrid X25519+ML-KEM-768). Devices authenticate each other with keys that only they hold. The worst a malicious server can do is refuse to introduce you.

## What stays on your devices

Tunlion keeps its state in one folder:

- Linux: `~/.config/tunlion` (or `$XDG_CONFIG_HOME/tunlion`)
- macOS: `~/Library/Application Support/tunlion`
- Windows: `%APPDATA%\tunlion\config`
- Android: the app's private storage
- Override with `TUNLION_CONFIG_DIR`

On Linux and macOS the folder is readable only by you. It holds:

- **Keys.** Your device key, and your owner key if this is your main device. On macOS the owner key can live in the Secure Enclave (Touch ID); on Android it lives in the Android Keystore.
- **Paired devices** and their pairing secrets.
- **Your access rules.**
- **An access history.** This records who used which device, for what (for example "shell" or "files"), when, and whether it was allowed. It is shared only with your own devices in your mesh. Entries older than 90 days are pruned once the history reaches 4,096 entries.
- **Transfer history.** The last 200 transfers: file name, size, peer name and time.
- **Logs.** A received-files log, a daemon log, and a connection diagnostics file capped at 512 KB.
- **Settings and caches.**

Your devices tell each other which local networks they are on, so you can choose routes. This travels only over the encrypted links between your own devices.

Received files go to `~/Tunlion` unless you choose another folder. The desktop app keeps its own small logs and preferences in a separate `tunlion-desktop` folder. The Android app opts out of cloud backup.

There is no analytics SDK, no crash reporter and no advertising identifier in any tunlion app.

**Other network contacts.** When you set a mesh name (`tunlion set mesh-name`), the CLI checks that the name is not a real top-level domain by asking your system's DNS resolvers and, if they drop the query, Cloudflare (1.1.1.1) and Quad9 (9.9.9.9). The query contains only the name you chose.

**Update checks:**

- **CLI:** checks GitHub only when you run `tunlion update`. The request carries a `tunlion/<version>` user agent.
- **Desktop app:** checks GitHub for a new version about once a day, and also when you choose "Check for updates". This does not happen on .deb/.rpm installs.
- **Android app:** does not check for updates itself.

## Third parties

| Who | Role | What they can see |
|---|---|---|
| InterServer | Hosts the signaling and relay server | Anything on that server, including the in-memory and logged data described here |
| Cloudflare | Sits in front of the signaling server (Cloudflare Tunnel); serves the website; runs a second relay; hosts the apt/rpm package repositories (R2); its public DNS resolver (1.1.1.1) is asked only when you set a mesh name and your own resolver drops the check | IP addresses and request metadata. Cloudflare terminates HTTPS for the signaling server, so it can see signaling messages (device names, connection setup data). It cannot see your end-to-end encrypted traffic, even when relaying it. We have no Logpush or other log export set up on our Cloudflare account, so only Cloudflare's standard logging and retention apply. |
| Google | Public STUN server (`stun.l.google.com`), used to discover your public address. On by default in each device's STUN list; you can remove it (setup asks, or `tunlion set stun`) | Your IP address, at connection setup, while it is in your list |
| Quad9 | Public DNS resolver, asked only when you set a mesh name and your own resolver drops the check | Your IP address and the name you chose |
| GitHub | Hosts the source code and release downloads; answers update checks | Your IP address and app version when you download or check for updates |
| npm, Homebrew, winget, apt/rpm | Distribution only | Whatever those services log when you install; tunlion sends them nothing at runtime |

We do not sell or share data with anyone else, and we do not use advertising or tracking services.

## How long we keep things

- **The signaling server keeps its state in memory only.** Nothing is written to a database, and a restart erases all of it.
  - Pairing codes expire after 10 minutes, or as soon as they are used.
  - A connection is forgotten when it disconnects.
  - Session tokens expire 24 hours after last use.
  - Rate-limit counters last about a minute.
- **Server logs record connection events.** Each entry has:
  - a timestamp;
  - the event type (connect, join, sync, pairing);
  - random connection and session ids;
  - room and channel identifiers;
  - pairing code numbers;
  - the diagnostic reports described above (from devices and browsers with diagnostics on).

  They do not contain IP addresses or device names. The logs are size-capped and rotate automatically, which at current traffic means about two weeks.
- **Relay logs record errors only.** These entries can include client and peer IP addresses. They are size-capped and rotate in about a week.
- **Cloudflare, Google and GitHub** keep their own logs under their own policies.

## Deleting your data

- **On a device:**
  - `tunlion down` then `tunlion reset` deletes everything in the tunlion folder (keys, paired devices, rules, history, logs).
  - `tunlion uninstall` removes the background service.
  - Uninstalling the package does not delete the tunlion folder or your received files. Delete those folders yourself if you want them gone.
  - `tunlion devices forget <name>` removes one paired device.
- **On our servers:** there is no account to delete. Everything the signaling server holds expires on its own within 24 hours, and logs rotate out as described above. If you want something removed sooner, contact us.

## Self-hosting

You can avoid our servers entirely. Run the open-source signaling server and relay yourself (`deploy/` in the repository), then point tunlion at it with `--server https://your.server`, the `TUNLION_SERVER` environment variable, or `tunlion set server https://your.server`. Connection diagnostics, while on, then go to your server, not ours.

## Contact

Privacy questions: `agboolabdulkabir@gmail.com`

Changes to this statement are tracked in the repository's history.
