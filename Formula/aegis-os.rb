class AegisOs < Formula
  desc "Kernel-enforced sandbox, CoW shadow workspace, and MCP firewall for Claude Code, Codex, OpenCode, Hermes, and AGY"
  homepage "https://github.com/heurion-org/aegis-os"
  version "0.17.0"
  license "Apache-2.0"
  head "https://github.com/heurion-org/aegis-os.git", branch: "main"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.17.0/aegis-os-v0.17.0-aarch64-apple-darwin.tar.gz"
      sha256 "9daf33f4393525038dc5effefb568cdeb04151ab580b4edd1780ec8cdef85eb5"
    else
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.17.0/aegis-os-v0.17.0-x86_64-apple-darwin.tar.gz"
      sha256 "4bdad99c5204dcd96f956a498ee5eedaed502062c3127eebbfb4ebdeee9a7b8f"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.17.0/aegis-os-v0.17.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "10972106480936f83709b234837e59deb4162546952049ebab8d27ef9dee48ee"
    else
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.17.0/aegis-os-v0.17.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "56b542b96c70f0c145af56829002cf62349935f1452dab2380d23737f3290f4c"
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
