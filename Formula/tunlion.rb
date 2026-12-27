# Homebrew formula for the tunlion CLI — lives in Abdk4Moura/homebrew-tap.
# Regenerated per release by packaging/release-followup.sh.
class Tunlion < Formula
  desc "P2P file transfer between terminals and browsers - no upload, no account"
  homepage "https://tunlion.autumated.com"
  version "0.9.8"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Abdk4Moura/tunlion/releases/download/cli-v0.9.8/tunlion-aarch64-apple-darwin.tar.gz"
      sha256 "35c5b17843ef29389d42bd37ec503490000c6461a2a414725704684024c5d269"
    else
      url "https://github.com/Abdk4Moura/tunlion/releases/download/cli-v0.9.8/tunlion-x86_64-apple-darwin.tar.gz"
      sha256 "a80d420d990952b8179c757e4b922a61b2b851d07717c538cd769a89cda81c38"
    end
  end

  on_linux do
    url "https://github.com/Abdk4Moura/tunlion/releases/download/cli-v0.9.8/tunlion-x86_64-unknown-linux-musl.tar.gz"
    sha256 "f72a5b84ad3c92b272ae0fa04131fd07f5988cea70a139cec4c045e8cc3a9622"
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
