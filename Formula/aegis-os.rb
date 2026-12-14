class AegisOs < Formula
  desc "Kernel-enforced sandbox, CoW shadow workspace, and MCP firewall for Claude Code, Codex, OpenCode, Hermes, and AGY"
  homepage "https://github.com/heurion-org/aegis-os"
  version "0.17.2"
  license "Apache-2.0"
  head "https://github.com/heurion-org/aegis-os.git", branch: "main"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.17.2/aegis-os-v0.17.2-aarch64-apple-darwin.tar.gz"
      sha256 "c2eb5fe5a62caa40a6da2e7411a6284f73c5d968e77c9e486d4ed66c8b9810a5"
    else
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.17.2/aegis-os-v0.17.2-x86_64-apple-darwin.tar.gz"
      sha256 "476449ea6bb1408b806abab6a545c8df43758046eccb6b2db1e4ecffc6b91969"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.17.2/aegis-os-v0.17.2-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "6a3d558a0fea67de468d746f4524b02ca18493b6131faa340402e99f9d7efd49"
    else
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.17.2/aegis-os-v0.17.2-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "ec418c17798fb79663219c24d96ea3a50eae38dc84694d68f3ced98b7986acf2"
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
