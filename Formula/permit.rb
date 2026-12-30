class Permit < Formula
  desc "Let coding agents read AWS safely and ask before each change"
  homepage "https://github.com/glutamate-dev/permit"
  license "MIT"
  head "https://github.com/glutamate-dev/permit.git", branch: "main"

  depends_on "go" => :build
  depends_on :macos

  deny_network_access!

  def fetch
    system "go", "mod", "download"
  end

  def install
    system "go", "build", *std_go_args
  end

  def caveats
    "Protect every Claude Code and Codex session with: permit on"
  end

  test do
    assert_match "deny_read", shell_output("#{bin}/permit codex-file")
    assert_match "permit on", shell_output("#{bin}/permit help")
  end
end
