class Unpipe < Formula
  desc "Zero-dependency GitHub Actions supply-chain auditor and commit-SHA pinner"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unpipe"
  version "1.0.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unpipe/releases/download/v#{version}/unpipe_#{version}_darwin_arm64.tar.gz"
      sha256 "72e2d0b0bc1e4219ca81b1df0d4468eef483271e42ab6d682250fff79c6f4b5a"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unpipe/releases/download/v#{version}/unpipe_#{version}_darwin_amd64.tar.gz"
      sha256 "9cf44703be0a88136c0c692ed8cf7caf23126a5ce62441b4d8d512170baebd74"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unpipe/releases/download/v#{version}/unpipe_#{version}_linux_arm64.tar.gz"
      sha256 "9b2c12d14d71b3fa0ad7ffb4d48e834190c2fcbe2648ada34f2158dca709c790"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unpipe/releases/download/v#{version}/unpipe_#{version}_linux_amd64.tar.gz"
      sha256 "4f3b5cb7523982ffd2b5acf9c0097110028034bc1c02ecd2c7a10ba36a3a76e6"
    end
  end

  def install
    bin.install "unpipe"
  end

  test do
    assert_match "pinner", shell_output("#{bin}/unpipe test")
  end
end
