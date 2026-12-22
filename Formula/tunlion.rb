# Homebrew formula for the tunlion CLI — lives in Abdk4Moura/homebrew-tap.
# Regenerated per release by packaging/release-followup.sh.
class Tunlion < Formula
  desc "P2P file transfer between terminals and browsers - no upload, no account"
  homepage "https://tunlion.autumated.com"
  version "0.9.6"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Abdk4Moura/tunlion/releases/download/cli-v0.9.6/tunlion-aarch64-apple-darwin.tar.gz"
      sha256 "3682ba1605aaa6b8b2bcf448892a1cc68452831e3be73f96f877110e6af417db"
    else
      url "https://github.com/Abdk4Moura/tunlion/releases/download/cli-v0.9.6/tunlion-x86_64-apple-darwin.tar.gz"
      sha256 "b3b70ea1bd1be161d27562644415c49d402cda3cf852c8a836ed644095f11341"
    end
  end

  on_linux do
    url "https://github.com/Abdk4Moura/tunlion/releases/download/cli-v0.9.6/tunlion-x86_64-unknown-linux-musl.tar.gz"
    sha256 "6a1cba5b3a61d4e50ec17110a23dc1f23c3a52ff6a2f0a50352466765c31dd91"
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
