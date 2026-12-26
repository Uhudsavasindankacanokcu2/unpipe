class Unpipe < Formula
  desc "Zero-dependency GitHub Actions supply-chain auditor and commit-SHA pinner"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unpipe"
  version "1.0.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unpipe/releases/download/v#{version}/unpipe_#{version}_darwin_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unpipe/releases/download/v#{version}/unpipe_#{version}_darwin_amd64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unpipe/releases/download/v#{version}/unpipe_#{version}_linux_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unpipe/releases/download/v#{version}/unpipe_#{version}_linux_amd64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  def install
    bin.install "unpipe"
  end

  test do
    assert_match "pinner", shell_output("#{bin}/unpipe test")
  end
end
