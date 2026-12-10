class AegisOs < Formula
  desc "Kernel-enforced sandbox, CoW shadow workspace, and MCP firewall for Claude Code, Codex, OpenCode, Hermes, and AGY"
  homepage "https://github.com/heurion-org/aegis-os"
  version "0.15.6"
  license "Apache-2.0"
  head "https://github.com/heurion-org/aegis-os.git", branch: "main"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.15.6/aegis-os-v0.15.6-aarch64-apple-darwin.tar.gz"
      sha256 "9d745d0f3f3fb1cd003aae0031669fdb4f54fb487ee4be02f0d54efc353fd2ef"
    else
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.15.6/aegis-os-v0.15.6-x86_64-apple-darwin.tar.gz"
      sha256 "7b0f5162649befab0220d3b8e617cc7d3c8d9f14f12ef7749415aba3aa29efc6"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.15.6/aegis-os-v0.15.6-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "6f2303ec775fe7ad4e13e5624c9ec79ff41b7a9ce47850db2ed835c603f46db1"
    else
      url "https://github.com/heurion-org/aegis-os/releases/download/v0.15.6/aegis-os-v0.15.6-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "703568a23fac03c9db914dcb1bfcdf2c4800d75eba2163428e5b94191c67ffc5"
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
