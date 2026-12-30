class ClearadiServer < Formula
  desc "Standalone pure-Rust Anisette v1/v3 HTTP server backed by ClearADI (zero Apple binaries)"
  homepage "https://github.com/ehmo/imsg"
  head "https://github.com/ehmo/imsg.git", branch: "main"
  license :cannot_represent # MITNC-1.0 + Apache-2.0 crates (see LICENSE and NOTICE)

  depends_on "protobuf" => :build
  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "bins/clearadi-server")
  end

  test do
    assert_match "clearadi-server ", shell_output("#{bin}/clearadi-server --version")
  end
end
