# Third-party notices: tunlion desktop

tunlion's own source, this directory included, is MIT (see `LICENSE` at the
repository root). The desktop app's binaries also contain third-party
crates, each under its own licence, pinned in `desktop/Cargo.lock`.

## Slint

The popover and the native window (`tunlion-popover`, built from
`desktop/popover` and `desktop/ui-slint`) link [Slint](https://slint.dev) 1.19.1, by SixtyFPS
GmbH.

- Slint is offered as `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR
  LicenseRef-Slint-Software-3.0`. tunlion uses it under the **Slint
  Royalty-free Desktop, Mobile, and Web Applications License 2.0**:
  <https://github.com/slint-ui/slint/blob/master/LICENSES/LicenseRef-Slint-Royalty-free-2.0.md>
- **Attribution:** the licence asks for the "Made with Slint" badge on a
  public page where the binaries are downloaded. It is in `desktop/README.md`
  under "Install", which is also the notes of every desktop release on
  GitHub, where the installers are downloaded:

  [![Made with Slint](https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png)](https://slint.dev)

- **What it allows and does not:** distributing Slint as part of this
  desktop application. It does not cover embedded systems, distributing
  Slint alone, or an application that exposes Slint's APIs; and Slint's own
  licence notices must stay in place.
- **Rebuilding or forking:** tunlion's source stays MIT. Anyone who builds
  and distributes the popover chooses their own Slint licence (one of the
  three above) and meets its terms.
- `scripts/check-deps.py` keeps Slint in the popover alone: the tray, the
  shared crate, the Tauri process and the CLI never link it.
