# Homebrew formula for the tunlion CLI — lives in Abdk4Moura/homebrew-tap.
# Regenerated per release by packaging/release-followup.sh.
class Tunlion < Formula
  desc "P2P file transfer between terminals and browsers - no upload, no account"
  homepage "https://tunlion.autumated.com"
  version "0.9.7"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Abdk4Moura/tunlion/releases/download/cli-v0.9.7/tunlion-aarch64-apple-darwin.tar.gz"
      sha256 "7a85bbf45710849fea1f9e030d719783123485509fb00b6d88bfddd16cdb6d8b"
    else
      url "https://github.com/Abdk4Moura/tunlion/releases/download/cli-v0.9.7/tunlion-x86_64-apple-darwin.tar.gz"
      sha256 "b4dd1a3cc2637b199860b9e3f80981ca7d6d288a3bd52f01b794d85217f5c252"
    end
  end

  on_linux do
    url "https://github.com/Abdk4Moura/tunlion/releases/download/cli-v0.9.7/tunlion-x86_64-unknown-linux-musl.tar.gz"
    sha256 "63cdb4821f513bfe05c6bcb073fcc376f78940a1b713b1d8da80bcef96f3561b"
  end

  def install
    bin.install "tunlion"
    # The security key helper, invoked from beside the CLI only (macOS, Linux).
    bin.install "tunlion-fido"
    on_macos do
      # The Touch ID owner key's helper, invoked from beside the CLI only.
      bin.install "tunlion-touchid"
    end
    # `tl` is a convenience alias; it resolves to the canonical binary, so
    # `tl update` and `tl --version` behave exactly like `tunlion ...`.
    bin.install_symlink "tunlion" => "tl"
    generate_completions_from_executable(bin/"tunlion", "completions")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/tunlion --version")
    assert_match version.to_s, shell_output("#{bin}/tl --version")
  end
end
