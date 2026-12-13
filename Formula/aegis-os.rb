class AegisOs < Formula
  desc "Kernel-enforced sandbox, CoW shadow workspace, and MCP firewall for Claude Code, Codex, OpenCode, Hermes, and AGY"
  homepage "https://github.com/heurion-org/aegis-os"
  version "0.17.1"
  license "Apache-2.0"
  head "https://github.com/heurion-org/aegis-os.git", branch: "main"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.17.1/aegis-os-v0.17.1-aarch64-apple-darwin.tar.gz"
      sha256 "414a29a9cee3c4075d46a75c4b2f109e61aa3a8c5802f67ab9c0d2c4563ba375"
    else
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.17.1/aegis-os-v0.17.1-x86_64-apple-darwin.tar.gz"
      sha256 "c33f9d1b117d19013aea737879a1cb2a1d29cf9eeb97e38427e4d0400642f165"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.17.1/aegis-os-v0.17.1-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "ddbf8689149e6e0228c08492776675101e79b065a827ba3970c81d6b1b154325"
    else
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.17.1/aegis-os-v0.17.1-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "091318c5254ab64ad2571a1d221d482fb1b4023e352a06876fa15f681a10f238"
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
