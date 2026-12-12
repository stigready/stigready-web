# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: MIT
# The home page's catalog tables are in its raw HTML (SEO/AEO baseline 2026-12-11): scripts/render-homepage-tables.py
# writes the Base, Applied and StigForge rows into index.html from catalog.json and stigforge-factory.json; the page's
# script still replaces them at load. This control fails when index.html is stale against those files, and proves the
# check fails on a stale copy.
require 'fileutils'
require 'open3'
require 'tmpdir'

HT_ROOT = File.expand_path(File.join(File.dirname(__FILE__), '..', '..', '..', '..'))
HT_SCRIPT = File.join(HT_ROOT, 'scripts', 'render-homepage-tables.py')
HT_OUT, HT_STATUS = Open3.capture2e('python3', '-I', HT_SCRIPT, '--check', '--root', HT_ROOT)

control 'web-home-tables-match-input' do
  impact 1.0
  title 'index.html carries the catalog tables render-homepage-tables.py writes from catalog.json and stigforge-factory.json'
  desc 'scripts/render-homepage-tables.py --check output:', HT_OUT
  describe 'render-homepage-tables.py --check exit status' do
    subject { HT_STATUS.exitstatus }
    it { should eq 0 }
  end
  describe 'index.html raw HTML' do
    subject { File.read(File.join(HT_ROOT, 'index.html')) }
    it { should_not include('Loading catalog') }
  end
end

control 'web-home-tables-guard-fails' do
  impact 1.0
  title 'The home-table check rejects an index.html whose rows no longer match catalog.json'
  out, rc = Dir.mktmpdir('home-tables') do |dir|
    %w[index.html catalog.json stigforge-factory.json].each { |f| FileUtils.cp(File.join(HT_ROOT, f), dir) }
    page = File.join(dir, 'index.html')
    File.write(page, File.read(page).sub('>Coming soon</span>', '>AWS Marketplace</span>'))
    o, st = Open3.capture2e('python3', '-I', HT_SCRIPT, '--check', '--root', dir)
    [o, st.exitstatus]
  end
  describe 'render-homepage-tables.py --check on a stale copy' do
    it('exits 1') { expect(rc).to eq 1 }
    it('says the tables differ') { expect(out).to match(/tables differ/) }
  end
end
