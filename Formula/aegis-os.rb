class AegisOs < Formula
  desc "Kernel-enforced sandbox, CoW shadow workspace, and MCP firewall for Claude Code, Codex, OpenCode, Hermes, and AGY"
  homepage "https://github.com/heurion-org/aegis-os"
  version "0.15.4"
  license "Apache-2.0"
  head "https://github.com/heurion-org/aegis-os.git", branch: "main"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.15.4/aegis-os-v0.15.4-aarch64-apple-darwin.tar.gz"
      sha256 "2936e2e7b44faf770769d216d6c666a1dc885cd3ffe72245a956b65ec1c4afa1"
    else
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.15.4/aegis-os-v0.15.4-x86_64-apple-darwin.tar.gz"
      sha256 "7e14b8524c30e33d1873ef1d49928e0581c7da451860b5d07cd0320986582ea0"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.15.4/aegis-os-v0.15.4-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "366a735d41835aba18eb2548b7dfacf4c1634fc132175612280e43a9ec5795fa"
    else
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.15.4/aegis-os-v0.15.4-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "7b206fca3a8b3f25bcc60f361caa630db4deac48313361b3aac4740085b04432"
    end
  end

  head do
    depends_on "rust" => :build
  end

  def install
    if File.exist?("aegis-os")
      bin.install "aegis-os"
    else
      system "cargo", "install", *std_cargo_args(path: "crates/aos-cli")
    end
    # Install short alias `aos` alongside `aegis-os`
    bin.install_symlink "aegis-os" => "aos"
  end

  def caveats
    <<~EOS
      Quickstart (`aos` is installed as a short alias for `aegis-os`):

      1. Run a 5-second local exposure & prompt-fatigue audit:
           aegis-os audit-me

      2. Launch any coding agent inside the kernel-enforced CoW sandbox:
           aegis-os run -- claude          # or: codex / opencode / agy / hermes
           aegis-os diff                   # inspect shadow changes (--json supported)
           aegis-os commit                 # SHA-256 TOCTOU-pinned promotion to host

      3. Optional: wire transparent enforced shims & client integrations (default):
           aegis-os install                # install ~/.aegis/bin enforced shims + hooks/MCP
           aegis-os install --no-shim      # client hooks/MCP only (launch via `aegis-os run`)
    EOS
  end

  test do
    assert_match "aegis-os", shell_output("#{bin}/aegis-os --version")
    system "#{bin}/aegis-os", "install", "--home-dir", testpath, "--dry-run"
  end
end
