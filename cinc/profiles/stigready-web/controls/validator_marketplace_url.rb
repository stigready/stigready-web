# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: MIT
# stigready-web#104: scripts/validate-site.py refuses an 'available' catalog row whose marketplace_url is not an AWS
# Marketplace product link (https://aws.amazon.com/marketplace/pp/), the same predicate index.html uses to render the
# listing link. Without it the renderer silently shows such a row as "Coming soon" while validation passes.
# - web-validator-marketplace-url: a scratch tree with validate-site.py and a one-row catalog.json. A URL on another
#   host and a non-string URL each exit 1 and are named; a Marketplace product URL exits 0 and is not named.
# Same scratch-tree pattern as validator_xml.rb; the validate job's venv when present.
require 'json'
require 'open3'
require 'tmpdir'
require 'fileutils'

VMU_ROOT = File.expand_path(File.join(File.dirname(__FILE__), '..', '..', '..', '..'))
VMU_SCRIPT = File.join(VMU_ROOT, 'scripts', 'validate-site.py')
VMU_VENV_PY = File.join(VMU_ROOT, '.ci-venv', 'bin', 'python')
VMU_PYTHON = File.executable?(VMU_VENV_PY) ? VMU_VENV_PY : 'python3'
# One 'available' row of the real catalog, so the row follows REQUIRED_KEYS; only marketplace_url is changed.
VMU_ROW = JSON.parse(File.read(File.join(VMU_ROOT, 'catalog.json'))).fetch('products')
              .find { |p| p['availability'] == 'available' }.freeze

def vmu_run(url)
  Dir.mktmpdir('validator-mp-url') do |dir|
    FileUtils.mkdir_p(File.join(dir, 'scripts'))
    FileUtils.cp(VMU_SCRIPT, File.join(dir, 'scripts')) if File.file?(VMU_SCRIPT)
    File.write(File.join(dir, 'catalog.json'), JSON.generate('products' => [VMU_ROW.merge('marketplace_url' => url)]))
    File.write(File.join(dir, 'index.html'), "<!doctype html>\n") # the validator reads the home page
    Open3.capture2e('git', '-C', dir, 'init', '-q')
    Open3.capture2e('git', '-C', dir, 'add', '-A')
    out, st = Open3.capture2e(VMU_PYTHON, File.join(dir, 'scripts', 'validate-site.py'))
    [out, st.exitstatus]
  end
end

VMU_CASES = {
  'a URL on another host' => ['https://example.com/pp/x', 1],
  'a non-string URL' => [123, 1],
  'an AWS Marketplace product URL' => ['https://aws.amazon.com/marketplace/pp/prodview-x', 0]
}.freeze
VMU_RESULTS = VMU_CASES.to_h { |what, (url, want)| [what, [url, want, *vmu_run(url)]] }.freeze

control 'web-validator-marketplace-url' do
  impact 1.0
  title "validate-site.py refuses an 'available' row whose marketplace_url is not a Marketplace product link " \
        '(stigready-web#104)'
  VMU_RESULTS.each do |what, (url, want, out, rc)|
    describe "validate-site.py on an 'available' row with #{what}" do
      it("exits #{want}") { expect(rc).to eq(want), out }
      if want.zero?
        it('does not name marketplace_url') { expect(out).not_to match(/marketplace_url/), out }
      else
        it('names it as not an AWS Marketplace product URL') do
          # Python's repr of the value: 'text' for a string, 123 for a number.
          shown = Regexp.escape(url.is_a?(String) ? "'#{url}'" : url.to_s)
          expect(out).to match(/marketplace_url is not an AWS Marketplace product URL: #{shown}/), out
        end
      end
    end
  end
end
