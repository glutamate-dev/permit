class Permit < Formula
  desc "Delegate scoped reads, Git pushes and reviewed changes to coding agents"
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

  test do
    changes = shell_output("#{bin}/permit changes help")
    assert_match "permit changes review", changes
    assert_match "permit changes rollback", changes
    assert_match "permit kubectl save", shell_output("#{bin}/permit kubectl help")
    assert_match "permit git save", shell_output("#{bin}/permit git help")
    output = shell_output("#{bin}/permit policy --region eu-central-1")
    regional = JSON.parse(output).fetch("Statement").first
    assert_includes regional.fetch("Action"), "ecs:ListClusters"
    assert_equal "eu-central-1", regional.dig("Condition", "StringEquals", "aws:RequestedRegion")
  end
end
