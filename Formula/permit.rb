class Permit < Formula
  desc "Run coding agents with a sandboxed AWS CLI proxy"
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
    output = shell_output("#{bin}/permit inspect --demo ecs list-clusters")
    assert_equal ["arn:aws:ecs:eu-central-1:000000000000:cluster/demo"], JSON.parse(output).fetch("clusterArns")
    system bin/"permit", "doctor", "--demo"
  end
end
