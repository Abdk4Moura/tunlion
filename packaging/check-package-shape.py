#!/usr/bin/env python3
"""Checks the `tl` alias packaging without building Rust.

Covers the files a release consumes:
  - Homebrew formula template AND the rendered in-repo Formula
  - the npm manifest and launcher
  - the Windows portable ZIP's managed tl.cmd and its installer fallback
  - the winget manifest's deliberate single command alias
  - the Linux .deb/.rpm config, install receipt and package script
  - the installers' printed text (no em dash)

Run: python3 packaging/check-package-shape.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TL_MARKER = "@rem Tunlion tl launcher. Managed by scripts/install.ps1."

errors: list[str] = []


def read(rel: str) -> str:
    path = ROOT / rel
    if not path.is_file():
        errors.append(f"{rel}: missing")
        return ""
    return path.read_text(encoding="utf-8")


def require(rel: str, text: str, needle: str) -> None:
    if needle not in text:
        errors.append(f"{rel}: missing {needle!r}")


def main() -> int:
    # ------------------------------------------------------------- Homebrew
    for rel in ("packaging/brew/tunlion.rb.tmpl", "Formula/tunlion.rb"):
        formula = read(rel)
        require(rel, formula, 'bin.install "tunlion"')
        require(rel, formula, 'bin.install_symlink "tunlion" => "tl"')
        require(rel, formula, 'shell_output("#{bin}/tunlion --version")')
        require(rel, formula, 'shell_output("#{bin}/tl --version")')

    # ------------------------------------------------------------------ npm
    rel = "packaging/npm/package.json"
    raw = read(rel)
    try:
        pkg = json.loads(raw)
    except json.JSONDecodeError as exc:
        errors.append(f"{rel}: invalid JSON: {exc}")
        pkg = {}
    bins = pkg.get("bin") or {}
    if bins.get("tunlion") != "bin/tunlion.js":
        errors.append(f"{rel}: bin.tunlion must be bin/tunlion.js")
    if bins.get("tl") != bins.get("tunlion"):
        errors.append(f"{rel}: bin.tl must map to the same launcher as bin.tunlion")
    launcher = read("packaging/npm/bin/tunlion.js")
    if not launcher.startswith("#!/usr/bin/env node\n"):
        errors.append("packaging/npm/bin/tunlion.js: missing node shebang")
    if "bin/" not in (pkg.get("files") or []):
        errors.append(f"{rel}: files must include bin/")
    if "test/package.test.js" not in ((pkg.get("scripts") or {}).get("test") or ""):
        errors.append(f"{rel}: test script must run test/package.test.js")

    # ------------------------------------------------------ Windows portable
    rel = "packaging/windows/tl.cmd"
    tl = read(rel)
    expected_tl = (
        f"{TL_MARKER}\n"
        "@echo off\n"
        '"%~dp0tunlion.exe" %*\n'
        "exit /b %errorlevel%\n"
    )
    if tl != expected_tl:
        errors.append(f"{rel}: managed launcher content changed; update the installer fallback too")

    rel = "scripts/install.ps1"
    installer = read(rel)
    require(rel, installer, f"$TlMarker = '{TL_MARKER}'")
    require(rel, installer, "$TlLauncherContent = @'")
    require(rel, installer, 'Join-Path $extract \'tl.cmd\'')
    require(rel, installer, "Test-TlLauncherOwned")
    start = installer.find("$TlLauncherContent = @'")
    end = installer.find("\n'@", start)
    if start < 0 or end < 0:
        errors.append(f"{rel}: could not read the tl.cmd fallback here-string")
    else:
        fallback = installer[start:end].split("\n", 1)[1] + "\n"
        if fallback != expected_tl:
            errors.append(f"{rel}: embedded tl.cmd fallback diverges from {rel.replace('scripts/install.ps1', 'packaging/windows/tl.cmd')}")

    rel = ".github/workflows/cli-release.yml"
    release = read(rel)
    require(rel, release, "packaging/windows/tl.cmd")
    require(rel, release, "Copy-Item -LiteralPath $tl -Destination out/")

    # --------------------------------------------------------------- winget
    rel = "packaging/winget/Abdk4Moura.Tunlion.installer.yaml.tmpl"
    winget = read(rel)
    aliases = [line.strip() for line in winget.splitlines() if line.strip().startswith("PortableCommandAlias:")]
    if aliases != ["PortableCommandAlias: tunlion"]:
        errors.append(f"{rel}: must expose exactly the canonical tunlion alias, got {aliases}")
    # winget policy 1.5.1: moderators require a public privacy statement,
    # linked from the default-locale manifest.
    rel = "packaging/winget/Abdk4Moura.Tunlion.locale.en-US.yaml.tmpl"
    require(rel, read(rel), "\nPrivacyUrl: https://github.com/Abdk4Moura/tunlion/blob/main/PRIVACY.md\n")

    # ------------------------------------------------------------ user docs
    # Exact paragraph: the installers do NOT all preserve an existing `tl`, and
    # winget's reason for exposing one alias is that a .cmd cannot be a portable
    # nested file. A wording change must revisit those claims deliberately.
    readme_tl = (
        "Homebrew and npm install `tl` too. Homebrew reports a link conflict and "
        "leaves an existing `tl` in its bin directory in place; npm writes both "
        "shims into its global prefix and can replace an existing `tl` there. "
        "Only the curl/PowerShell installers check your `PATH` and leave a "
        "pre-existing `tl` untouched. winget exposes only `tunlion`: "
        "winget can carry several portable aliases, but a `.cmd` cannot be a "
        "portable nested file, so `tl` comes from the Windows release ZIP or "
        "PowerShell installer instead."
    )
    readme = " ".join(read("README.md").split())
    if " ".join(readme_tl.split()) not in readme:
        errors.append("README.md: the `tl` install-scope paragraph changed; re-check the brew/npm/winget caveats")

    # ------------------------------------------------ Linux .deb and .rpm
    # The ownership rule in docs/operations/packaging-repos.md: `tunlion` owns
    # /usr/bin/tunlion and its receipt, provides the virtual tunlion-cli, and
    # ships no `tl` (a system path cannot do the installers' "only if free"
    # check, and dpkg/rpm would refuse to install over another owner's tl).
    rel = "packaging/linux/nfpm.yaml"
    nfpm = read(rel)
    require(rel, nfpm, "name: tunlion\n")
    require(rel, nfpm, "dst: /usr/bin/tunlion\n")
    require(rel, nfpm, "dst: /usr/share/tunlion/install.json\n")
    require(rel, nfpm, "provides:\n  - tunlion-cli\n")
    if "/usr/bin/tl\n" in nfpm:
        errors.append(f"{rel}: the packages must not ship /usr/bin/tl")
    if "\nconflicts:" in nfpm or "\nreplaces:" in nfpm:
        errors.append(f"{rel}: the CLI package declares no conflicts; tunlion-desktop carries them")
    rel = "packaging/linux/install-receipt.json.in"
    template = read(rel)
    receipt_sources = {"apt", "rpm", "aur", "desktop", "install-sh", "brew", "winget", "scoop"}
    for src in ("apt", "rpm"):
        try:
            r = json.loads(template.replace("@SOURCE@", src).replace("@CHANNEL@", "stable"))
        except json.JSONDecodeError as exc:
            errors.append(f"{rel}: not JSON after substitution: {exc}")
            break
        if r != {"source": src, "channel": "stable", "pkg": "tunlion"}:
            errors.append(f"{rel}: receipt must be exactly source/channel/pkg, got {r}")
    # The Rust side must accept every documented source.
    rust = read("cli/src/platform/install_source.rs")
    enum = rust[rust.find("pub enum ReceiptSource"):]
    enum = enum[: enum.find("}")]
    rust_sources = {
        "".join("-" + c.lower() if c.isupper() else c for c in v.strip().rstrip(",")).lstrip("-")
        for v in enum.splitlines()[1:]
        if v.strip() and not v.strip().startswith("//")
    }
    if rust_sources != receipt_sources:
        errors.append(f"cli/src/platform/install_source.rs: ReceiptSource is {sorted(rust_sources)}, documented {sorted(receipt_sources)}")
    require("scripts/install.sh", read("scripts/install.sh"), '{"source":"install-sh","channel":"stable","pkg":"tunlion","bin":')
    require("scripts/install.ps1", read("scripts/install.ps1"), "source = 'install-sh'; channel = 'stable'; pkg = 'tunlion'; bin = $exe")
    rel = "packaging/linux/postinstall.sh"
    for n, line in enumerate(read(rel).splitlines(), 1):
        code = line.strip()
        if "systemctl" in code and not code.startswith(("echo ", "#")):
            errors.append(f"{rel}:{n}: the package script must only print restart advice, never run systemctl")
    # An upgrade asks the new binary and the running daemon's binary the
    # state question `tunlion update` asks before it swaps, and says when the
    # new one cannot read what the running daemon reads.
    post = read(rel)
    for needle in ('"/proc/$pid/exe" id', '/usr/bin/tunlion id', '[ "$old" -eq 0 ] && [ "$new" -eq 9 ]', "do not restart that daemon"):
        require(rel, post, needle)

    # ------------------------------------------------- desktop `tl` surfaces
    # The desktop puts the same two names on the command line (the tray's
    # desktop/tray/src/cmdline.rs NAMES): Windows ships the CLI release's
    # tl.cmd beside tunlion.exe; .deb/.rpm link /usr/bin/tl -> tunlion from
    # a package script only when no tl is there (no package-owned file, so
    # dpkg/rpm never clash with another owner's tl).
    rel = "desktop/src-tauri/tauri.windows.conf.json"
    require(rel, read(rel), '"../../packaging/windows/tl.cmd": "tl.cmd"')
    require(rel, read(rel), '"../packaging/user-path.ps1": "user-path.ps1"')
    rel = "desktop/src-tauri/tauri.conf.json"
    conf = json.loads(read(rel))
    for fmt in ("deb", "rpm"):
        c = conf["bundle"]["linux"][fmt]
        if c.get("postInstallScript") != "../packaging/linux-tl-postinst.sh" or c.get("preRemoveScript") != "../packaging/linux-tl-prerm.sh":
            errors.append(f"{rel}: the {fmt} package must run the tl postinst/prerm scripts")
        if any(dst.endswith("/bin/tl") for dst in c.get("files", {})):
            errors.append(f"{rel}: the {fmt} package must not own /usr/bin/tl")
    rel = "desktop/packaging/linux-tl-postinst.sh"
    require(rel, read(rel), 'ln -s tunlion "$link"')
    require(rel, read(rel), "command -v tl")
    rel = "desktop/packaging/nsis-hooks.nsh"
    nsh = read(rel)
    for needle in ('"/NOPATH"', "IfSilent tl_add_path", "/SD IDYES", 'user-path.ps1" add "$INSTDIR"', 'user-path.ps1" remove "$INSTDIR"'):
        require(rel, nsh, needle)
    # PATH is edited only through user-path.ps1 (no spliced -Command script).
    if "SetEnvironmentVariable('Path'" in nsh:
        errors.append(f"{rel}: edit PATH through user-path.ps1, not an inline script")
    rel = "desktop/packaging/user-path.ps1"
    up = read(rel)
    for needle in ("DoNotExpandEnvironmentNames", "RegistryValueKind]::ExpandString", "TrimEnd('\\')"):
        require(rel, up, needle)
    require("desktop/tray/src/cmdline.rs", read("desktop/tray/src/cmdline.rs"), 'pub const NAMES: [&str; 2] = ["tunlion", "tl"];')

    # ------------------------------------------------------- installer text
    # What these print reaches every new user first (`curl ... | sh`, `irm |
    # iex`, the npm shim). No em dash in any of it: the house style for
    # user-facing text, and a byte some Windows consoles render as mojibake.
    for rel in (
        "scripts/install.sh",
        "scripts/install.ps1",
        "packaging/npm/bin/tunlion.js",
        "packaging/npm/scripts/postinstall.js",
        "packaging/linux/postinstall.sh",
        "packaging/linux/nfpm.yaml",
        "docs/operations/packaging-repos.md",
        "desktop/packaging/linux-tl-postinst.sh",
        "desktop/packaging/linux-tl-prerm.sh",
        "desktop/packaging/nsis-hooks.nsh",
        "desktop/packaging/user-path.ps1",
    ):
        for n, line in enumerate(read(rel).splitlines(), 1):
            if "\u2014" in line:
                errors.append(f"{rel}:{n}: em dash in installer text: {line.strip()}")

    if errors:
        for err in errors:
            print(f"check-package-shape: FAIL: {err}", file=sys.stderr)
        return 1
    print("check-package-shape: PASS: brew, npm, Windows ZIP/installer, winget alias and Linux package shape")
    return 0


if __name__ == "__main__":
    sys.exit(main())
