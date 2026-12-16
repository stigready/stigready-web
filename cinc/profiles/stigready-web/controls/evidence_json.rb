# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: MIT
# The public evidence summary as JSON, applied/evidence/evidence.json, written by scripts/build-evidence-pages.py
# beside the evidence pages for machine readers (the public read-only MCP server reads it instead of parsing HTML).
# - web-evidence-json-published: it is valid JSON with schema 1, has one entry per available Applied row of
#   catalog.json, each id is the catalog row id (<line>-<os_key>-<arch>-<profile>), and every openscap.score equals the
#   catalog.json score of its row: null, with score_status "pending-inventory" and score_text "pending inventory", where
#   catalog.json withholds the score. The score its version page prints must be the same.
# - web-evidence-json-no-leaks: the file names no AMI id, no 12-digit AWS account id and no internal host name.
# - web-evidence-json-leak-guard-fails: the leak check flags each kind of seeded bad sample.
# That the file is exactly what the generator writes is checked by web-evidence-pages-match-input (--check).
require 'json'
require 'set'

EJ_ROOT = File.expand_path(File.join(File.dirname(__FILE__), '..', '..', '..', '..'))
EJ_PATH = File.join(EJ_ROOT, 'applied', 'evidence', 'evidence.json')
EJ_RAW = File.file?(EJ_PATH) ? File.read(EJ_PATH) : nil
EJ_DOC = begin
  EJ_RAW && JSON.parse(EJ_RAW)
rescue JSON::ParserError
  nil
end
EJ_CATALOG = JSON.parse(File.read(File.join(EJ_ROOT, 'catalog.json')))

module EvidenceJsonLeak
  module_function

  # name => pattern. Account ids: 12 digits not inside a longer digit or hex run, so the 12-digit runs that occur inside
  # SHA-256 digests (hex) are not mistaken for account ids.
  PATTERNS = {
    'AMI id' => /\bami-[0-9a-f]{8,17}\b/i,
    'AWS account id' => /(?<![0-9A-Za-z])\d{12}(?![0-9A-Za-z])/,
    'internal host name (.consul)' => /\.consul\b/i,
    'internal host name (.internal)' => /\.internal\b/i,
    'internal host name (qemu-)' => /\bqemu-/i,
    'internal host name (ultron)' => /\bultron\b/i,
    'tailnet IP (100.x)' => /\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b/,
    'tailnet host name (.ts.net)' => /\.ts\.net\b/i,
  }.freeze

  def findings(text)
    PATTERNS.flat_map { |name, re| text.to_s.scan(re).map { |hit| "#{name}: #{Array(hit).first || hit}" } }
  end
end

control 'web-evidence-json-published' do
  impact 1.0
  title 'applied/evidence/evidence.json lists every available Applied image with the score catalog.json publishes'
  describe 'applied/evidence/evidence.json' do
    it('exists') { expect(EJ_RAW).not_to be_nil }
    it('is valid JSON') { expect(EJ_DOC).to be_a(Hash) }
  end
  doc = EJ_DOC.is_a?(Hash) ? EJ_DOC : {}
  cells = doc['cells'].is_a?(Array) ? doc['cells'] : []
  applied = EJ_CATALOG.fetch('products', []).select { |p| p['line'] == 'stigapplied' && p['availability'] == 'available' }
  rows = applied.to_h { |p| ["#{p['line']}-#{p['os_key']}-#{p['arch']}-#{p['profile']}", p] }

  describe 'its header' do
    it('has schema 1') { expect(doc['schema']).to eq(1) }
    it('names its source') { expect(doc['source']).to eq('https://stigready.com/applied/evidence/') }
    it('has a generated date') { expect(doc['generated']).to match(/\A\d{4}-\d\d-\d\d\z/) }
    it('has a disclaimer') { expect(doc['disclaimer'].to_s).to include('Not affiliated') }
  end

  describe 'its cells' do
    it("has one entry per available Applied row of catalog.json (#{rows.size})") { expect(cells.size).to eq(rows.size) }
    it('has unique ids') { expect(cells.map { |c| c['id'] }.uniq.size).to eq(cells.size) }
    it('has exactly the ids of the available Applied rows') { expect(cells.map { |c| c['id'] }.sort).to eq(rows.keys.sort) }
  end

  bad_ids = cells.reject { |c| c['id'] == "stigapplied-#{c['cell']}" }.map { |c| c['id'] }
  describe 'cells whose id is not stigapplied-<cell>' do
    it { expect(bad_ids).to eq([]) }
  end

  score_problems = cells.flat_map do |c|
    row = rows[c['id']]
    next ["#{c['id']}: no available Applied row in catalog.json"] unless row

    o = c['openscap'].is_a?(Hash) ? c['openscap'] : {}
    out = []
    out << "#{c['id']}: score #{o['score'].inspect} is not the catalog.json score #{row['score'].inspect}" unless o['score'] == row['score']
    want_status = row['score'].nil? ? 'pending-inventory' : 'reported'
    out << "#{c['id']}: score_status #{o['score_status'].inspect}, expected #{want_status}" unless o['score_status'] == want_status
    want_text = row['score'].nil? ? 'pending inventory' : format('%.1f%%', row['score'])
    out << "#{c['id']}: score_text #{o['score_text'].inspect}, expected #{want_text}" unless o['score_text'] == want_text
    out << "#{c['id']}: catalog_version #{c['catalog_version'].inspect} is not #{row['version'].inspect}" unless c['catalog_version'].to_s == row['version'].to_s
    # The version page prints the score, or "pending inventory", in its OpenSCAP score tile.
    page = File.join(EJ_ROOT, 'applied', 'evidence', c['cell'].to_s, "v#{c['evidence_version']}", 'index.html')
    if File.file?(page)
      tile = File.read(page)[%r{<div class="k">OpenSCAP score</div><div class="v">([^<]*)</div>}, 1]
      out << "#{c['id']}: score_text #{o['score_text'].inspect} is not what its version page prints (#{tile.inspect})" unless tile == o['score_text']
    else
      out << "#{c['id']}: no version page #{page.delete_prefix(EJ_ROOT + '/')}"
    end
    # A pending-review cell keeps the reviewed evidence version and says so on its product page.
    product = File.join(EJ_ROOT, 'applied', 'evidence', c['cell'].to_s, 'index.html')
    if File.file?(product)
      note = File.read(product)[%r{<p class="muted">(The evidence summary for v[^<]*pending review[^<]*)</p>}, 1]
      want = note ? 'pending-review' : 'reviewed'
      out << "#{c['id']}: review_status #{c['review_status'].inspect}, the product page says #{want}" unless c['review_status'] == want
      out << "#{c['id']}: review_note #{c['review_note'].inspect} is not the product page's #{note.inspect}" unless c['review_note'] == note
    end
    out
  end
  describe 'cells whose score, status, version or review note differs from catalog.json or the pages' do
    it { expect(score_problems).to eq([]) }
  end
end

control 'web-evidence-json-no-leaks' do
  impact 1.0
  title 'applied/evidence/evidence.json names no AMI id, AWS account id or internal host name'
  describe 'leak findings in applied/evidence/evidence.json' do
    it { expect(EJ_RAW.nil? ? ['applied/evidence/evidence.json is missing'] : EvidenceJsonLeak.findings(EJ_RAW)).to eq([]) }
  end
end

control 'web-evidence-json-leak-guard-fails' do
  impact 1.0
  title 'The evidence.json leak check flags a seeded bad sample of each kind'
  seeds = {
    'AMI id' => 'built from ami-0123456789abcdef0',
    'AWS account id' => 'shared with account 123456789012 today',
    'internal host name (.consul)' => 'http://cairn.service.consul:8091/',
    'internal host name (.internal)' => 'runner.build.internal',
    'internal host name (qemu-)' => 'qemu-3 guest',
    'internal host name (ultron)' => 'built on ultron',
    'tailnet IP (100.x)' => 'peer 100.101.2.3',
    'tailnet host name (.ts.net)' => 'host.tail1234.ts.net',
  }
  seeds.each do |kind, text|
    describe "a sample seeded with #{kind} (#{text})" do
      it('is flagged') { expect(EvidenceJsonLeak.findings(%({\"note\": \"#{text}\"})).map { |f| f.split(':').first }).to include(kind) }
    end
  end
  describe 'a seeded copy of the real evidence.json' do
    seeded = EJ_RAW.to_s.sub('"cells"', '"seed": "ami-0abc1234def567890 in 210987654321 on ultron", "cells"')
    it('is flagged for the AMI id, the account id and the host') do
      expect(EvidenceJsonLeak.findings(seeded).map { |f| f.split(':').first }.uniq.sort)
        .to eq(['AMI id', 'AWS account id', 'internal host name (ultron)'])
    end
  end
  describe 'SHA-256 digests with 12-digit runs, and a score like 100.0' do
    it('are not flagged') do
      expect(EvidenceJsonLeak.findings('"sha256": "b26f16a1ff057433377267c3a1140aa3", "score": 100.0')).to eq([])
    end
  end
end
