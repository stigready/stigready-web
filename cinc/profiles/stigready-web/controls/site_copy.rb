# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: MIT
# Site copy invariants (decision 0003: CINC asserts).
# - Decision 0094 (claude-agents#153): no page uses "CIS Hardened AMI/Image(s)" as a label for our images (CIS
#   Hardened Images is CIS's own product), and every page carries the non-affiliation and trademark sentences.
# - claude-agents#154: one availability story. catalog.json is the source (publish-catalog.py marks a row available
#   only while the Marketplace reconcile reports its listing Public on the current AMI). While any row is available
#   no page may say the listings are still rolling out or that listing URLs are not published, and both catalog
#   tables render each row's availability.
require 'json'

COPY_ROOT = File.expand_path(File.join(File.dirname(__FILE__), '..', '..', '..', '..'))
COPY_PAGES = Dir.chdir(COPY_ROOT) { IO.popen(%w[git ls-files -z -- *.html], &:read).split("\0").sort }
COPY_BODIES = COPY_PAGES.to_h { |rel| [rel, File.binread(File.join(COPY_ROOT, rel)).force_encoding('UTF-8').scrub('')] }
COPY_CATALOG = JSON.parse(File.read(File.join(COPY_ROOT, 'catalog.json')))
COPY_AVAILABLE = COPY_CATALOG.fetch('products', []).count { |p| p['availability'] == 'available' }

# "CIS hardened AMI", "CIS Hardened Image(s)", any case or spacing (markup entities aside).
CIS_PRODUCT_LABEL = /\bCIS\s+hardened\s+(?:AMIs?|images?)\b/i
NON_AFFILIATION = 'Not affiliated with or endorsed by DISA, DoD, NIST, CIS, Red Hat, Canonical, Amazon, the Rocky Enterprise Software Foundation, or the AlmaLinux OS Foundation.'
CIS_TRADEMARK = 'CIS® and CIS Benchmarks™ are trademarks of the Center for Internet Security, Inc.'
# stigready-web#72: every OS family catalog.json sells carries its trademark attribution on every page, in the wording
# of the role-README notice (stigforge#216, generator/generate_role.py _OS_MARKS and _LINUX_MARK). Keyed by the start
# of catalog.json's `os` value; an OS with no entry here fails until its mark is added.
# stigready-web#89: the Red Hat and Amazon sentences also name the other marks of the same holder that the site uses
# (Ansible; AWS, AWS Marketplace, Graviton), so those two sentences are the site's wording, not the role README's.
RED_HAT_TRADEMARK = 'Red Hat®, Red Hat Enterprise Linux® and Ansible® are trademarks of Red Hat, Inc.'
AMAZON_TRADEMARK = 'Amazon Web Services, AWS, AWS Marketplace, Graviton and Amazon Linux are trademarks of ' \
                   'Amazon.com, Inc. or its affiliates.'
OS_TRADEMARKS = {
  'RHEL' => RED_HAT_TRADEMARK,
  'Ubuntu' => 'Ubuntu® is a trademark of Canonical Ltd.',
  'Amazon Linux' => AMAZON_TRADEMARK,
  'Rocky Linux' => 'Rocky Linux is a trademark of the Rocky Enterprise Software Foundation.',
  'AlmaLinux' => 'AlmaLinux is a trademark of the AlmaLinux OS Foundation.'
}.freeze
LINUX_TRADEMARK = 'Linux is the registered trademark of Linus Torvalds in the U.S. and other countries.'
# Phrases that say no listing is live, or that listing URLs are withheld.
NOT_LIVE_PHRASES = [
  /listings?\s+(?:are\s+)?(?:rolling|roll)\s+out/i,
  /until\s+public\s+subscribe/i,
  /do\s+not\s+publish\s+per-SKU/i,
  /per-SKU\s+listing\s+URLs/i,
  /Marketplace\s+is\s+coming\s+soon/i
].freeze

control 'web-copy-pages-found' do
  impact 1.0
  title 'The site-copy controls see the pages and the catalog'
  describe 'tracked .html pages' do
    subject { COPY_PAGES }
    it { should include 'index.html' }
    it { should include 'applied/index.html' }
  end
  describe 'catalog.json products' do
    subject { COPY_CATALOG.fetch('products', []) }
    it { should_not be_empty }
  end
end

control 'web-no-cis-product-name' do
  impact 1.0
  title 'No page labels our images with the CIS Hardened Images product name (decision 0094)'
  desc 'Say "hardened to the CIS Benchmark" or "CIS Benchmark L1/L2 AMI" instead.'
  COPY_PAGES.each do |rel|
    describe "#{rel} uses of the CIS Hardened product name" do
      subject { COPY_BODIES[rel].scan(CIS_PRODUCT_LABEL) }
      it { should be_empty }
    end
  end
end

control 'web-non-affiliation-on-every-page' do
  impact 1.0
  title 'Every page carries the non-affiliation and CIS trademark sentences (decision 0094 point 3)'
  COPY_PAGES.each do |rel|
    describe "#{rel} non-affiliation and trademark sentences" do
      subject { COPY_BODIES[rel] }
      it { should include NON_AFFILIATION }
      it { should include CIS_TRADEMARK }
    end
  end
end

COPY_OS_NAMES = COPY_CATALOG.fetch('products', []).map { |p| p['os'].to_s }.uniq.sort
COPY_OS_FAMILIES = COPY_OS_NAMES.map { |os| [os, OS_TRADEMARKS.keys.find { |k| os.start_with?("#{k} ") || os == k }] }

control 'web-os-trademarks-on-every-page' do
  impact 1.0
  title 'Every page attributes the trademark of each OS family catalog.json sells, and Linux (stigready-web#72)'
  describe 'catalog.json OS names with no trademark sentence in OS_TRADEMARKS' do
    subject { COPY_OS_FAMILIES.select { |_os, fam| fam.nil? }.map(&:first) }
    it { should be_empty }
  end
  marks = COPY_OS_FAMILIES.map(&:last).compact.uniq.sort.map { |fam| OS_TRADEMARKS[fam] } + [LINUX_TRADEMARK]
  COPY_PAGES.each do |rel|
    describe "#{rel} OS trademark sentences missing" do
      subject { marks.reject { |m| COPY_BODIES[rel].include?(m) } }
      it { should be_empty }
    end
  end
end

# stigready-web#89: every page names AWS Marketplace or Ansible, or shares the footer with pages that do, so every
# page carries both holder sentences whatever catalog.json sells.
control 'web-vendor-trademarks-on-every-page' do
  impact 1.0
  title 'Every page attributes the Amazon (AWS, AWS Marketplace, Graviton) and Red Hat (Ansible) marks (stigready-web#89)'
  COPY_PAGES.each do |rel|
    describe "#{rel} Amazon and Red Hat trademark sentences missing" do
      subject { [AMAZON_TRADEMARK, RED_HAT_TRADEMARK].reject { |m| COPY_BODIES[rel].include?(m) } }
      it { should be_empty }
    end
  end
end

control 'web-one-availability-story' do
  impact 1.0
  title 'Page copy agrees with catalog.json availability, and both catalog tables show it per row (claude-agents#154)'
  if COPY_AVAILABLE.positive?
    COPY_PAGES.each do |rel|
      describe "#{rel} 'not live yet' wording while #{COPY_AVAILABLE} catalog rows are available" do
        subject { NOT_LIVE_PHRASES.flat_map { |re| COPY_BODIES[rel].scan(re) } }
        it { should be_empty }
      end
    end
  end
  index = COPY_BODIES.fetch('index.html', '')
  %w[renderBase renderApplied].each do |fn|
    body = index[/function #{fn}\(\)\s*\{.*?\n    \}\n/m].to_s
    describe "index.html #{fn}() renders availability for each row" do
      subject { body }
      it { should include 'availabilityCell(p)' }
    end
  end
end

# stigready-web#70 left every page saying StigReady Applied was "coming soon" / "Not yet" / a "planned" price while
# all 56 Applied listings were Public on AWS Marketplace. While catalog.json marks any Applied row available, no page
# may say Applied is not on Marketplace; a page that states an Applied count must state the catalog's count.
COPY_APPLIED = COPY_CATALOG.fetch('products', []).select { |p| p['line'] == 'stigapplied' }
COPY_APPLIED_AVAILABLE = COPY_APPLIED.count { |p| p['availability'] == 'available' }
APPLIED_NOT_LIVE_PHRASES = [
  /Applied\s+(?:listings?\s+)?(?:(?:on\s+AWS\s+Marketplace\s+)?(?:are|is)\s+)?coming\s+soon/i,
  /Applied[^.<"]{0,60}listings\s+are\s+coming\s+soon/i,
  /Not\s+yet\.\s+StigReady\s+Applied/i,
  /Is\s+Applied\s+on\s+AWS\s+Marketplace\s+yet/i,
  /Planned\s+software\s+fee/i,
  /planned\s+price/i,
  /early\s+access\s+to\s+Applied/i,
  /Marketplace\s+listings\s+coming\s+soon/i
].freeze
APPLIED_COUNT_CLAIM = /(?:All\s+(\d+)\s+StigReady\s+Applied\s+images|StigReady\s+Applied\s+\((\d+)\s+(?:of\s+\d+\s+)?images\))/
# stigready-web#83: the same for Base. "StigReady Base (N images)" or "(N of M images)" must equal the number of available
# `stigready` rows (the "of M" form since stigready#6372).
COPY_BASE_AVAILABLE = COPY_CATALOG.fetch('products', []).count { |p| p['line'] == 'stigready' && p['availability'] == 'available' }
BASE_COUNT_CLAIM = /StigReady\s+Base\s+\((\d+)\s+(?:of\s+\d+\s+)?images\)/

control 'web-applied-availability-story' do
  impact 1.0
  title 'Applied copy agrees with catalog.json: no "coming soon" while Applied rows are available, and counts match'
  describe 'catalog.json Applied rows' do
    subject { COPY_APPLIED }
    it { should_not be_empty }
  end
  COPY_PAGES.each do |rel|
    if COPY_APPLIED_AVAILABLE.positive?
      describe "#{rel} 'Applied not on Marketplace' wording while #{COPY_APPLIED_AVAILABLE} Applied rows are available" do
        subject { APPLIED_NOT_LIVE_PHRASES.flat_map { |re| COPY_BODIES[rel].scan(re) } }
        it { should be_empty }
      end
    end
    describe "#{rel} Applied counts stated in copy" do
      subject { COPY_BODIES[rel].scan(APPLIED_COUNT_CLAIM).flatten.compact.map(&:to_i).uniq - [COPY_APPLIED_AVAILABLE] }
      it { should be_empty }
    end
  end
  describe "catalog.json available Base rows" do
    subject { COPY_BASE_AVAILABLE }
    it { should be_positive }
  end
  COPY_PAGES.each do |rel|
    describe "#{rel} Base counts stated in copy" do
      subject { COPY_BODIES[rel].scan(BASE_COUNT_CLAIM).flatten.map(&:to_i).uniq - [COPY_BASE_AVAILABLE] }
      it { should be_empty }
    end
  end
end
