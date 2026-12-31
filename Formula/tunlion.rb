# Homebrew formula for the tunlion CLI — lives in Abdk4Moura/homebrew-tap.
# Regenerated per release by packaging/release-followup.sh.
class Tunlion < Formula
  desc "P2P file transfer between terminals and browsers - no upload, no account"
  homepage "https://tunlion.autumated.com"
  version "0.9.9"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Abdk4Moura/tunlion/releases/download/cli-v0.9.9/tunlion-aarch64-apple-darwin.tar.gz"
      sha256 "9a32aca5648f443f5d0fdcadf02126329c670ba6ebea6c28c8f1a71af11876f4"
    else
      url "https://github.com/Abdk4Moura/tunlion/releases/download/cli-v0.9.9/tunlion-x86_64-apple-darwin.tar.gz"
      sha256 "f14b4333b53e009305853db17439a0b71ef7d50e7a9f67e13ba8d9804d352b13"
    end
  end

  on_linux do
    url "https://github.com/Abdk4Moura/tunlion/releases/download/cli-v0.9.9/tunlion-x86_64-unknown-linux-musl.tar.gz"
    sha256 "d642201f0c7e5a24b67418a4c05c77fec7b5c38982e1927082e73370731c991d"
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
