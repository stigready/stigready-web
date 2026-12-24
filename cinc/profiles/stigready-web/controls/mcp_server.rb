# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: MIT
# The public read-only MCP server in mcp/ (catalog tools for AI assistants). It is not part of the site: GitHub Pages must
# never publish it, and its own tests run here, in validate, with the pinned Node the copy-truth controls already use
# (COPY_TRUTH_NODE, scripts/render/setup.sh). The server's packages come from mcp/package-lock.json (npm ci, integrity
# checked, no install scripts) into a scratch copy of mcp/, so the checkout is not changed.
#   web-mcp-not-published   _config.yml excludes mcp/, so no mcp/ path is in what Pages would publish; without the
#                           exclude the same computation would publish mcp/ files (the check bites).
#   web-mcp-lockfile        exact dependency versions, a lockfile v3 whose every package has an integrity hash.
#   web-mcp-tests           node --test over mcp/test: the four tools, withholding, cache, size, HTTP and leak tests.
#   web-mcp-leak-seed-fails the leak test run over a seeded bad catalog (MCP_LEAK_SEED=1) must fail and name the leak.
#   web-mcp-coverage        the same tests with Node's built-in coverage and a baseline floor (lines 90, branches 85,
#                           functions 88; measured 94.87 / 88.26 / 92.05 on 2026-12-23, src/local.js counted as 0).
#   web-mcp-audit           npm audit --audit-level=high over mcp/package-lock.json finds no high or critical advisory.
#                           Needs the npm registry; an audit that cannot run fails (never a pass).
#   web-mcp-terraform       the Lambda hosting root keeps its reviewed shape (cap, logs-only role, no phase 2, no account ID).
require 'json'
require 'yaml'
require 'open3'
require 'tmpdir'
require 'fileutils'

MCP_REPO = File.expand_path(File.join(File.dirname(__FILE__), '..', '..', '..', '..'))
MCP_DIR = File.join(MCP_REPO, 'mcp')

module McpPublished
  module_function

  # The rules GitHub Pages' Jekyll applies (as web-published-paths-site-only): hidden and _ paths, then excludes.
  def published(files, excludes)
    files.reject do |f|
      f.split('/').any? { |p| p.start_with?('.', '_') } ||
        excludes.any? { |pat| File.fnmatch?(pat, f) || f.start_with?(pat) }
    end
  end
end

MCP_FILES = Dir.chdir(MCP_REPO) { IO.popen(%w[git ls-files -z], &:read).split("\0") }
MCP_EXCLUDES = Array((YAML.safe_load(File.read(File.join(MCP_REPO, '_config.yml'))) || {})['exclude']).map(&:to_s)
MCP_TRACKED = MCP_FILES.grep(%r{\Amcp/})

# One scratch copy and one npm ci for both test controls.
MCP_RUN = lambda do
  node = ENV['COPY_TRUTH_NODE'].to_s
  node = 'node' unless !node.empty? && File.executable?(node)
  work = Dir.mktmpdir('mcp-ci')
  FileUtils.cp_r(File.join(MCP_DIR, '.'), work)
  FileUtils.rm_rf(File.join(work, 'node_modules'))
  out, st = Open3.capture2e('bash', File.join(work, 'scripts', 'ci-install.sh'), node, work)
  { node: node, work: work, install_out: out, installed: st.success? }
end.call

# Lambdas, not methods: a top-level def is not visible inside a control block.
MCP_NODE = lambda do |args, env = {}|
  next ["mcp install failed:\n#{MCP_RUN[:install_out]}", 99] unless MCP_RUN[:installed]

  out, st = Open3.capture2e(env, MCP_RUN[:node], *args, chdir: MCP_RUN[:work])
  [out, st.exitstatus]
end
MCP_TAIL = ->(text, n = 6000) { text.length > n ? text[-n..] : text }

control 'web-mcp-not-published' do
  impact 1.0
  title 'GitHub Pages does not publish the MCP server (mcp/ is excluded in _config.yml)'
  desc 'The server is code, not site. Jekyll leaves out every _config.yml exclude; mcp must be one, and no mcp/ path may
        be in the published set. The same computation without the exclude must publish mcp/ files.'
  describe 'mcp/' do
    it('is tracked (the server is in this repo)') { expect(MCP_TRACKED).not_to be_empty }
    it('is in the _config.yml exclude list') { expect(MCP_EXCLUDES).to include('mcp') }
    it('has no path in what Pages would publish') do
      expect(McpPublished.published(MCP_FILES, MCP_EXCLUDES).grep(%r{\Amcp/})).to eq([])
    end
    it('would be published without the exclude (the check bites)') do
      expect(McpPublished.published(MCP_FILES, MCP_EXCLUDES - ['mcp']).grep(%r{\Amcp/})).not_to be_empty
    end
  end
end

control 'web-mcp-lockfile' do
  impact 1.0
  title 'The MCP server pins its dependencies: exact versions and an integrity-checked lockfile'
  pkg = JSON.parse(File.read(File.join(MCP_DIR, 'package.json')))
  lock = JSON.parse(File.read(File.join(MCP_DIR, 'package-lock.json')))
  deps = (pkg['dependencies'] || {}).merge(pkg['devDependencies'] || {})
  pkgs = (lock['packages'] || {}).reject { |k, _| k.empty? }
  describe 'mcp/package.json and package-lock.json' do
    it('name only exact versions') { expect(deps.values.reject { |v| v.match?(/\A\d+\.\d+\.\d+\z/) }).to eq([]) }
    it('are a v3 lockfile') { expect(lock['lockfileVersion']).to eq(3) }
    it('lock every package with an integrity hash from the npm registry') do
      expect(pkgs.reject { |_, v| v['integrity'].to_s.start_with?('sha512-') && v['resolved'].to_s.start_with?('https://registry.npmjs.org/') }.keys).to eq([])
    end
    it('lock the declared versions') do
      expect(deps.reject { |n, v| (pkgs["node_modules/#{n}"] || {})['version'] == v }.keys).to eq([])
    end
  end
end

control 'web-mcp-tests' do
  impact 1.0
  title 'The MCP server tests pass (tools, withholding, cache, size, HTTP, leak)'
  out, rc = MCP_NODE.call(['--test', '--test-reporter=tap', 'test/*.test.js'])
  describe 'node --test mcp/test/*.test.js' do
    it('installs the locked packages') { expect(MCP_RUN[:installed]).to eq(true), MCP_TAIL.call(MCP_RUN[:install_out], 4000) }
    it('passes') { expect(rc).to eq(0), MCP_TAIL.call(out) }
    it('ran tests') { expect(out).to match(/^# pass [1-9]\d*$/) }
    it('had no failures') { expect(out).to match(/^# fail 0$/) }
  end
end

# Coverage uses the flags of mcp/package.json "test:coverage" (kept in step by the check below), so `npm run
# test:coverage` locally gives the same report and floor as CI.
MCP_COVERAGE_ARGS = ['--experimental-test-coverage', '--test-coverage-include-all', '--test-coverage-include=src/**',
                     '--test-coverage-lines=90', '--test-coverage-branches=85', '--test-coverage-functions=88'].freeze

control 'web-mcp-coverage' do
  impact 1.0
  title 'The MCP server tests keep the coverage baseline (lines >= 90%, branches >= 85%, functions >= 88%)'
  desc 'Node built-in --experimental-test-coverage over mcp/src, including files no test loads. Node exits non-zero when
        a threshold is not met. The floor sits a few points under the measured baseline so it catches regressions
        without flaking; raise it when coverage improves.'
  script = (JSON.parse(File.read(File.join(MCP_DIR, 'package.json'))).dig('scripts', 'test:coverage') || '')
  out, rc = MCP_NODE.call(['--test', '--test-reporter=tap', *MCP_COVERAGE_ARGS, 'test/*.test.js'])
  describe 'mcp/package.json scripts.test:coverage' do
    it('uses the same coverage flags and floor as this control') do
      expect(MCP_COVERAGE_ARGS.reject { |a| script.split.include?(a) }).to eq([])
    end
  end
  describe 'node --test --experimental-test-coverage mcp/test/*.test.js' do
    it('installs the locked packages') { expect(MCP_RUN[:installed]).to eq(true), MCP_TAIL.call(MCP_RUN[:install_out], 4000) }
    it('passes, and meets the coverage floor') { expect(rc).to eq(0), MCP_TAIL.call(out) }
    it('prints the coverage report') { expect(out).to match(/^# all files\s+\|/) }
    it('had no failures') { expect(out).to match(/^# fail 0$/) }
  end
end

# npm audit asks the npm registry for advisories on the installed lock. It runs in the scratch copy after the locked
# install, with its own empty cache, and never with --offline (which reports "found 0 vulnerabilities" without asking).
MCP_AUDIT = lambda do
  next ["mcp install failed:\n#{MCP_RUN[:install_out]}", 99, nil] unless MCP_RUN[:installed]

  npm = File.join(File.dirname(MCP_RUN[:node]), 'npm')
  npm = 'npm' unless File.executable?(npm)
  out, st = Open3.capture2e({ 'npm_config_cache' => Dir.mktmpdir('mcp-audit'), 'npm_config_update_notifier' => 'false' },
                            npm, 'audit', '--json', '--audit-level=high', chdir: MCP_RUN[:work])
  report = begin
    JSON.parse(out)
  rescue JSON::ParserError
    nil
  end
  [out, st.exitstatus, report]
end.call

control 'web-mcp-audit' do
  impact 1.0
  title 'mcp/ dependencies have no high or critical npm advisory (npm audit --audit-level=high)'
  desc 'The scan job runs offline against baked databases; this control runs npm audit against the registry in validate.
        Moderate and lower advisories are reported in the output but do not fail. An audit that cannot reach the
        registry, or returns no report, fails.'
  out, rc, report = MCP_AUDIT
  counts = report.is_a?(Hash) ? report.dig('metadata', 'vulnerabilities') : nil
  describe 'npm audit --audit-level=high in mcp/' do
    it('installs the locked packages') { expect(MCP_RUN[:installed]).to eq(true), MCP_TAIL.call(MCP_RUN[:install_out], 4000) }
    it('got an audit report from the registry') { expect(counts).to be_a(Hash), MCP_TAIL.call(out, 4000) }
    it('reports no high or critical vulnerability') do
      expect(counts.is_a?(Hash) ? counts['high'].to_i + counts['critical'].to_i : -1).to eq(0), MCP_TAIL.call(out, 4000)
    end
    it('exits 0') { expect(rc).to eq(0), MCP_TAIL.call(out, 4000) }
  end
end

control 'web-mcp-leak-seed-fails' do
  impact 1.0
  title 'The MCP leak test fails on a seeded bad catalog'
  desc 'MCP_LEAK_SEED=1 puts an AMI ID, an account ID, internal host names and a 100.64.0.0/10 address into allow-listed
        catalog and evidence fields. The leak test must fail and name them; a leak test that passes here detects nothing.'
  out, rc = MCP_NODE.call(['--test', '--test-reporter=tap', 'test/leak.test.js'], 'MCP_LEAK_SEED' => '1')
  describe 'MCP_LEAK_SEED=1 node --test mcp/test/leak.test.js' do
    it('fails') { expect(rc).not_to eq(0) }
    it('reports every seeded leak') do
      expect(out).to include('leaks in tool output')
      %w[ami-id aws-account-id host-consul host-internal host-qemu host-ultron host-tailnet cgnat-address].each do |k|
        expect(out).to include(k)
      end
    end
    it('fails only the output test (the pattern self-checks still pass)') { expect(out).to match(/^# fail 1$/) }
  end
end

# PR 2: the Lambda hosting root (mcp/terraform). Text checks on the reviewed shape, so a later edit that drops the
# concurrency cap, widens the role, adds phase-2 resources or commits an account ID fails here.
MCP_TF_DIR = File.join(MCP_DIR, 'terraform')
MCP_TF = Dir.glob(File.join(MCP_TF_DIR, '*.tf')).sort.to_h { |f| [File.basename(f), File.read(f)] }
MCP_TF_ALL = MCP_TF.values.join("\n")

control 'web-mcp-terraform' do
  impact 1.0
  title 'mcp/terraform: public function URL, capped, logs-only role, short retention, no phase-2 resources, no account ID'
  describe 'mcp/terraform/*.tf' do
    it('exist') { expect(MCP_TF.keys).to include('main.tf', 'variables.tf', 'versions.tf', 'outputs.tf') }
    it('use a partial S3 backend (bucket passed at init, not committed)') { expect(MCP_TF_ALL).to match(/backend "s3" \{\}/) }
    it('give the function URL no auth (public catalog data)') { expect(MCP_TF_ALL).to match(/authorization_type\s*=\s*"NONE"/) }
    it('cap concurrency (reserved, default 5)') do
      expect(MCP_TF_ALL).to match(/reserved_concurrent_executions\s*=\s*var\.reserved_concurrency/)
      expect(MCP_TF['variables.tf']).to match(/variable "reserved_concurrency" \{[^}]*default\s*=\s*5\b/m)
    end
    it('keep logs 14 days') do
      expect(MCP_TF_ALL).to match(/retention_in_days\s*=\s*var\.log_retention_days/)
      expect(MCP_TF['variables.tf']).to match(/variable "log_retention_days" \{[^}]*default\s*=\s*14\b/m)
    end
    it('let the role only write its own logs') do
      expect(MCP_TF_ALL.scan(/actions\s*=\s*\[([^\]]*)\]/).flatten.map(&:strip)).to eq(['"sts:AssumeRole"', '"logs:CreateLogStream", "logs:PutLogEvents"'])
      expect(MCP_TF_ALL).not_to match(/aws_iam_role_policy_attachment|managed_policy_arns|"\*:\*"|"logs:\*"/)
    end
    it('add no phase-2 resource (CloudFront, Route 53, ACM)') do
      expect(MCP_TF_ALL).not_to match(/resource "aws_(cloudfront|route53|acm)/)
    end
    it('name no 12-digit account ID') { expect(MCP_TF_ALL).not_to match(/(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])/) }
    it('set no environment variables or VPC on the function') { expect(MCP_TF_ALL).not_to match(/^\s*(environment|vpc_config)\s*\{/) }
  end
end

