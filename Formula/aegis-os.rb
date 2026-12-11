class AegisOs < Formula
  desc "Kernel-enforced sandbox, CoW shadow workspace, and MCP firewall for Claude Code, Codex, OpenCode, Hermes, and AGY"
  homepage "https://github.com/heurion-org/aegis-os"
  version "0.16.0"
  license "Apache-2.0"
  head "https://github.com/heurion-org/aegis-os.git", branch: "main"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.16.0/aegis-os-v0.16.0-aarch64-apple-darwin.tar.gz"
      sha256 "13ff6067556e9371b90e37e72f58f7c26019f1375c249d8744151d955610b190"
    else
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.16.0/aegis-os-v0.16.0-x86_64-apple-darwin.tar.gz"
      sha256 "f40ed516345002bf09961ec0ca3b2082ca746f4d6b244bb05a9e4662d7ae0169"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.16.0/aegis-os-v0.16.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "745a3424262557e3f3ede121061433b3e14e9faa01af0ae7b972615c426eda92"
    else
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.16.0/aegis-os-v0.16.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "45fe083dfe3b7cdc348b00def283cb222b58b7ba7088bdf6905e36fa3fc6af52"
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
