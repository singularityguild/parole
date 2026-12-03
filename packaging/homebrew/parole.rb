class Parole < Formula
  desc "Local secret broker, same-site misuse firewall, and Touch ID gate for AI agents"
  homepage "https://github.com/singularityguild/parole"
  url "https://github.com/singularityguild/parole/archive/refs/tags/v0.1.0.tar.gz"
  sha256 "REPLACE_WITH_TARBALL_SHA256"
  license any_of: ["MIT", "Apache-2.0"]

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/parole")
  end

  test do
    ENV["PAROLE_DISABLE_KEYCHAIN"] = "1"
    system "#{bin}/parole", "--home", testpath/"h", "init"
    assert_predicate testpath/"h/ca.crt.pem", :exist?
  end
end
