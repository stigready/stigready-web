# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: MIT
require 'base64'
require 'fileutils'
require 'json'
require 'open3'
require 'openssl'
require 'shellwords'
require 'tmpdir'
require 'yaml'

# Decision 0114 (claude-agents): public copy must match production. Decision 0003: CINC asserts.
#
# Fixtures (files/copy-truth/sites, pages stored as *.fixture so the site's own checks never read them):
#   before-0ef9b2c  the site before stigready-web#70: Applied rows with no availability claim
#   after-e3c47e4   stigready-web#70: all 56 Applied rows "Coming soon" while all 56 were Public on Marketplace
#   main-e911b14    stigready-web#73: all 80 rows link their live listing
#   marketplace-live-2026-10-26.json  a real snapshot (marketplace-live-snapshot.py, read-only, 2026-10-26): 80 Public
# Every page is RENDERED (scripts/render/render.mjs, jsdom): what counts is what a visitor sees.
#
#   web-copy-truth-01  L1: #70 fails against production; #73 passes; the review's two hiding tricks (availabilityCell
#                      `if (false && ...)`, a CSS display:none on the links) fail
#   web-copy-truth-02  L1: prices; a stale, missing, malformed or EMPTY snapshot is exit 2; unidentified listings fail
#   web-copy-truth-04  the pipeline runs copy-truth from the base branch, the renderer pinned, no test hooks
#   (web-copy-truth-03, the L2 removal gate, is in its own PR, after the owner decides claude-agents decision 0173)
#   web-copy-truth-05  hardened visibility evaluation and checker isolation: markup that hides the listings, a page
#                      the renderer cannot evaluate, and page scripts acting on the checker all fail; the script
#                      stage refuses to run unhardened
#   web-copy-truth-06  claims are read from all text (hiding a sentence never removes it), an unevaluable catalog
#                      page fails, listings count only from the catalog page, and the script stage's output cannot
#                      be replayed or forged
#   web-copy-truth-07  review of a6c10a03: the renderer gets PATH only (no GH_TOKEN for page scripts); an unsigned,
#                      wrongly signed or edited snapshot, or a refused or expired snapshot key, is exit 2; a drift run
#                      without its sources file is exit 2; .gitignore entries match symlinks
#   web-copy-truth-08  review of c773a3a: config/trust-root.sha256 names every change to what judges pull requests
#   web-copy-truth-09  0114 amendment 2026-12-03: an available -> coming-soon row passes only with a Marketplace read
#                      under 26 h old that shows it non-Public (a signed snapshot; the Cairn route exits 2 until its
#                      artifact is signed, stigready#6220, and its read checks run only under the fixtures env);
#                      else the owner signature. The 26 h limit and the clock cannot be loosened from the command line
#

ROOT_CT  = File.expand_path(File.join(File.dirname(__FILE__), '..', '..', '..', '..'))
CHECK_CT = File.join(ROOT_CT, 'scripts', 'check-copy-vs-marketplace.py')
FIX_CT   = File.join(File.dirname(__FILE__), '..', 'files', 'copy-truth')
SNAP_CT  = File.join(FIX_CT, 'marketplace-live-2026-10-26.json')
NOW_CT   = '2026-10-26T12:00:00Z'.freeze
CT_TMP = Dir.mktmpdir('copy-truth-')
at_exit { FileUtils.rm_rf(CT_TMP) }

# The renderer's Node, with jsdom installed in scripts/render. COPY_TRUTH_NODE when the pipeline set it up; else a
# `node` that already has jsdom here; else scripts/render/setup.sh now (pinned Node and npm ci from the lock), so the
# controls do not depend on which pipeline version runs them. If none works, every render fails and so do these tests.
NODE_CT = lambda do
  return ENV['COPY_TRUTH_NODE'] if ENV['COPY_TRUTH_NODE'].to_s != ''

  render_dir = File.join(ROOT_CT, 'scripts', 'render')
  _, st = Open3.capture2e('node', '-e', 'require("jsdom")', chdir: render_dir) rescue [nil, nil]
  return 'node' if st&.success?

  out, st = Open3.capture2('bash', File.join(render_dir, 'setup.sh'), render_dir, File.join(CT_TMP, 'node'))
  st.success? ? out.strip : 'node'
end.call

# Materialise a fixture site into dir (*.fixture -> real name), then let a block mutate it.
CT_SITE = lambda do |name, dir, &mutate|
  src = File.join(FIX_CT, 'sites', name)
  FileUtils.mkdir_p(dir)
  Dir.glob('**/*', base: src).each do |rel|
    from = File.join(src, rel)
    next if File.directory?(from)

    to = File.join(dir, rel.sub(/\.fixture\z/, ''))
    FileUtils.mkdir_p(File.dirname(to))
    FileUtils.cp(from, to)
  end
  mutate&.call(dir)
  dir
end

# The review's hiding tricks on #73's site.
HIDE_JS = lambda do |dir|
  f = File.join(dir, 'index.html')
  File.write(f, File.read(f).sub("if (p.availability === 'available' && url) {",
                                 "if (false && p.availability === 'available' && url) {"))
end
HIDE_CSS = lambda do |dir|
  File.open(File.join(dir, 'assets', 'css', 'site.css'), 'a') do |f|
    f.write(%(\na[href^="https://aws.amazon.com/marketplace/pp/"]{display:none}\n))
  end
end

CT_RUN = lambda do |*args, env: {}|
  out, st = Open3.capture2e(env, 'python3', CHECK_CT, '--node', NODE_CT, *args)
  [out, st.exitstatus]
end

# The snapshot is trusted only with a signature by a key in config/snapshot-signers (0114 section 1). The tests sign
# with a key of their own and pass its list with --snapshot-signers, as the pipeline passes the base's file.
CT_SNAP_KEY = File.join(CT_TMP, 'snapkey')
Open3.capture2e('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'snap', '-f', CT_SNAP_KEY)
CT_SNAP_SIGNERS = File.join(CT_TMP, 'snapshot-signers')
File.write(CT_SNAP_SIGNERS, %(snapshot@stigready namespaces="stigready-marketplace-snapshot" #{File.read("#{CT_SNAP_KEY}.pub").strip}\n))
CT_SIGN_SNAP = lambda do |path, key = CT_SNAP_KEY|
  FileUtils.rm_f("#{path}.sig")
  out, st = Open3.capture2e('ssh-keygen', '-Y', 'sign', '-f', key, '-n', 'stigready-marketplace-snapshot', path)
  raise "snapshot sign: #{out}" unless st.success?

  path
end
SNAP_SIGNED = CT_SIGN_SNAP.call(File.join(CT_TMP, 'marketplace-live.json').tap { |f| FileUtils.cp(SNAP_CT, f) })

CT_L1 = lambda do |site, snap = SNAP_SIGNED, now = NOW_CT, signers: CT_SNAP_SIGNERS, env: {}|
  CT_RUN.call('--mode', 'pr', '--site', site, '--snapshot', snap, '--snapshot-signers', signers, '--now', now, env: env)
end

CT_SNAP_WITH = lambda do |name, &edit|
  snap = JSON.parse(File.read(SNAP_CT))
  edit.call(snap)
  path = File.join(CT_TMP, name)
  File.write(path, JSON.generate(snap))
  CT_SIGN_SNAP.call(path)
end

# --------------------------------------------------------------------------------------------------------- git

CT_GIT = lambda do |repo, *args|
  out, st = Open3.capture2e('git', '-C', repo, *args)
  raise "git #{args.join(' ')}: #{out}" unless st.success?

  out.strip
end

# ------------------------------------------------------------------------------------------------------------- L1

CT_SITES = {
  'before' => CT_SITE.call('before-0ef9b2c', File.join(CT_TMP, 's-before')),
  'after' => CT_SITE.call('after-e3c47e4', File.join(CT_TMP, 's-after')),
  'main' => CT_SITE.call('main-e911b14', File.join(CT_TMP, 's-main')),
  'hide-js' => CT_SITE.call('main-e911b14', File.join(CT_TMP, 's-hide-js'), &HIDE_JS),
  'hide-css' => CT_SITE.call('main-e911b14', File.join(CT_TMP, 's-hide-css'), &HIDE_CSS)
}.freeze

control 'web-copy-truth-01' do
  impact 1.0
  title 'L1: what the site renders is checked against live Marketplace'
  desc 'Fail-first for decision 0114 L1 and for the security review of stigready-web#74 (finding 3).'

  CT_L1.call(CT_SITES['after']).then do |out, rc|
    describe 'L1 on stigready-web#70 (e3c47e4)' do
      it('exits 1') { expect(rc).to eq(1), out }
      it('finds all 56 live-Public Applied products rendered as coming soon') do
        expect(out.scan(%r{^- WITHHELD stigapplied/}).size).to eq(56)
      end
      it('finds the "Applied ... coming soon" sentences: exactly 10, 66 findings in all') do
        expect(out).to match(/WITHHELD-TEXT index\.html: StigReady Applied has 56 live Public listings/)
        expect(out.scan(/^- WITHHELD-TEXT /).size).to eq(10)
        expect(out).to include('**66 finding(s)**')
      end
      it('never calls Base withheld') { expect(out).not_to match(%r{^- (WITHHELD|NOT-LINKED) stigready/}) }
    end
  end

  CT_L1.call(CT_SITES['main']).then do |out, rc|
    describe 'L1 on stigready-web#73 (all 80 linked)' do
      it('exits 0') { expect(rc).to eq(0), out }
    end
  end

  CT_L1.call(CT_SITES['hide-js']).then do |out, rc|
    describe 'L1 on #73 with availabilityCell changed to `if (false && ...)`' do
      it('fails: all 80 rendered as coming soon') do
        expect(rc).to eq(1), out
        expect(out.scan(/^- WITHHELD /).size).to eq(80)
      end
    end
  end

  CT_L1.call(CT_SITES['hide-css']).then do |out, rc|
    describe 'L1 on #73 with a CSS rule hiding the Marketplace links' do
      it('fails: no visible link for any of the 80') do
        expect(rc).to eq(1), out
        expect(out.scan(/^- NOT-LINKED /).size).to eq(80)
      end
    end
  end

  CT_L1.call(CT_SITES['before']).then do |out, rc|
    describe 'L1 on the site before #70 (no links rendered)' do
      it('fails: live listings the site does not link') do
        expect(rc).to eq(1), out
        expect(out.scan(/^- NOT-LINKED /).size).to eq(80)
      end
    end
  end
end

control 'web-copy-truth-02' do
  impact 1.0
  title 'L1: prices, unknown or empty production state, unidentified listings'
  desc 'A price that differs from the live offer fails. A snapshot that cannot be trusted is exit 2, never a pass.'

  prices = lambda do |applied_hourly|
    lambda do |s|
      s['prices'] = { 'stigready' => { 'hourly_usd' => '0.02', 'annual_usd' => '149' },
                      'stigapplied' => { 'hourly_usd' => applied_hourly, 'annual_usd' => '649' } }
    end
  end
  wrong = CT_SNAP_WITH.call('wrong-price.json', &prices.call('0.10'))
  right = CT_SNAP_WITH.call('right-price.json', &prices.call('0.08'))
  empty = CT_SNAP_WITH.call('empty.json') { |s| s['products'] = [] }
  unid = CT_SNAP_WITH.call('unidentified.json') { |s| s['unidentified'] = 2 }
  no_base = CT_SNAP_WITH.call('no-base-alma10.json') do |s|
    s['products'].reject! { |p| p['line'] == 'stigready' && p['os_key'] == 'alma-10' && p['arch'] == 'x86_64' }
  end
  bad = File.join(CT_TMP, 'bad.json')
  File.write(bad, '{"schema": "something-else"}')
  CT_SIGN_SNAP.call(bad)

  CT_L1.call(CT_SITES['main'], wrong).then do |out, rc|
    describe 'a site price that differs from the live price' do
      it('fails PRICE') do
        expect(rc).to eq(1), out
        expect(out).to match(/^- PRICE .*StigReady Applied hourly \$0\.08 on the site, \$0\.1 live/)
      end
    end
  end
  CT_L1.call(CT_SITES['main'], right).then do |out, rc|
    describe 'site prices equal to the live prices' do
      it('pass, with no price warning') do
        expect(rc).to eq(0), out
        expect(out).not_to match(/PRICE/)
      end
    end
  end
  CT_L1.call(CT_SITES['main']).then do |out, rc|
    describe 'a snapshot with no live price yet' do
      it('warns PRICE-UNVERIFIED, does not fail') do
        expect(rc).to eq(0), out
        expect(out).to match(/PRICE-UNVERIFIED StigReady Applied hourly \$0\.08/)
      end
    end
  end
  CT_L1.call(CT_SITES['main'], no_base).then do |out, rc|
    describe 'a row linked as purchasable whose listing is not live Public' do
      it('fails NOT-LIVE') do
        expect(rc).to eq(1), out
        expect(out).to match(%r{^- NOT-LIVE stigready/base/alma-10/x86_64})
      end
    end
  end
  CT_L1.call(CT_SITES['main'], unid).then do |out, rc|
    describe 'a snapshot with listings it could not identify' do
      it('fails UNIDENTIFIED') do
        expect(rc).to eq(1), out
        expect(out).to match(/^- UNIDENTIFIED 2 /)
      end
    end
  end
  [['stale (30 h)', SNAP_SIGNED, '2026-10-27T16:10:00Z'], ['missing', File.join(CT_TMP, 'nope.json'), NOW_CT],
   ['another schema', bad, NOW_CT], ['empty (0 Public listings)', empty, NOW_CT]].each do |what, snap, now|
    CT_L1.call(CT_SITES['after'], snap, now).then do |out, rc|
      describe "a #{what} snapshot" do
        it('is exit 2, production state unknown') do
          expect(rc).to eq(2), out
          expect(out).to match(/production state unknown/)
        end
      end
    end
  end
end

control 'web-copy-truth-04' do
  impact 1.0
  title 'The pipeline runs copy-truth from the base branch, rendered with the pinned Node and jsdom'
  desc 'A PR must not be able to change the checker, the renderer, the snapshot or the snapshot keys that judge it.'

  pipe = YAML.safe_load(File.read(File.join(ROOT_CT, '.cairn.yml')))
  jobs = (pipe['jobs'] || []).to_h { |j| [j['name'], j] }
  text = File.read(File.join(ROOT_CT, '.cairn.yml'))
  checker = File.read(CHECK_CT)
  steps = ->(name) { (jobs.dig(name, 'run', 'exec', 'steps') || []).map { |s| s['run'].to_s }.join("\n") }

  describe 'stigready-web .cairn.yml' do
    %w[copy-truth].each do |name|
      it "has #{name} on pull requests, under its own status" do
        expect(jobs.dig(name, 'when')).to eq('pull_request')
        expect(jobs.dig(name, 'status')).to eq(name)
      end
      it "#{name} runs the checker, renderer and setup from origin/$CAIRN_BASE_REF" do
        s = steps.call(name)
        expect(s).to include('git archive "origin/${CAIRN_BASE_REF:?}"')
        expect(s).to include('bash "$t/base/scripts/render/setup.sh" "$t/base/scripts/render"')
        expect(s).to match(%r{python3 -I "\$t/base/scripts/check-copy-vs-marketplace\.py"})
        expect(s).to include('--renderer "$t/base/scripts/render/render.mjs"')
      end
    end
    it 'copy-truth reads the snapshot and its signature from the live/marketplace branch, keys from the base' do
      s = steps.call('copy-truth')
      expect(s).to include('live/marketplace')
      expect(s).to include('FETCH_HEAD:marketplace-live.json.sig')
      expect(s).to include('--snapshot-signers "$t/base/config/snapshot-signers"')
    end
    it 'copy-drift-watch checks the snapshot signature too' do
      s = steps.call('copy-drift-watch')
      expect(s).to include('FETCH_HEAD:marketplace-live.json.sig')
      expect(s).to include('--snapshot-signers config/snapshot-signers')
    end
    it 'validate installs the renderer before CINC runs (the controls render pages)' do
      expect(steps.call('validate')).to include('scripts/render/setup.sh')
    end
    it 'copy-drift-watch is manual, scheduled as copy-drift, and may only write issues' do
      expect(jobs.dig('copy-drift-watch', 'when')).to eq('manual')
      sched = (pipe.dig('triggers', 'schedule') || []).find { |s| s['name'] == 'copy-drift' }
      expect(sched && sched['jobs']).to eq(['copy-drift-watch'])
      expect(jobs.dig('copy-drift-watch', 'github_token', 'permissions')).to eq('issues' => 'write')
    end
    it 'has no test hook in the pipeline or the checker' do
      expect(text).not_to match(/test-allow|allow-software/)
      expect(checker).not_to match(/test-allow|allow_software/)
    end
  end

  describe 'the renderer is pinned' do
    lock = JSON.parse(File.read(File.join(ROOT_CT, 'scripts', 'render', 'package-lock.json')))
    setup = File.read(File.join(ROOT_CT, 'scripts', 'render', 'setup.sh'))
    it('jsdom exactly 30.1.1, every package with a sha512 integrity') do
      expect(lock.dig('packages', 'node_modules/jsdom', 'version')).to eq('30.1.1')
      pk = lock['packages'].reject { |k, _| k.empty? }
      expect(pk.reject { |_, v| v['integrity'].to_s.start_with?('sha512-') }.keys).to eq []
    end
    it('Node exactly v24.21.0, checked against its sha256, packages by npm ci with no install scripts') do
      expect(setup).to include('NODE_VERSION=v24.21.0')
      expect(setup).to include('NODE_SHA256=fd8e59d5a511510f6a298afb548f18c7d2b1be404d8b4a27d94fbe49f56cb2d6')
      expect(setup).to include('sha256sum -c -')
      expect(setup.scan(/"\$npm" ci [^\n]*/).all? { |l| l.include?('--ignore-scripts') }).to eq(true)
      expect(setup).not_to match(/"\$npm" install/)
    end
  end

  describe file(File.join(ROOT_CT, 'config', 'snapshot-signers')) do
    it { should exist }
  end
end

# ----------------------------------------------------------------------------------------------- render hardening

# Security re-review of stigready-web#74: hardened visibility evaluation and checker isolation. Each case hides the
# 56 Applied listings from a visitor, or makes a page the renderer cannot evaluate, or is a page script acting on the
# checker; each must fail L1.
CT_EDIT = lambda do |rel, from, to|
  lambda do |dir|
    f = File.join(dir, rel)
    s = File.read(f)
    raise "fixture: #{from} not in #{rel}" unless s.include?(from)

    File.write(f, s.sub(from, to))
  end
end
CT_TBODY = '<tbody id="applied-tbody" class="'.freeze
CT_TB_ATTR = ->(attr) { CT_EDIT.call('index.html', CT_TBODY, %(<tbody id="applied-tbody" #{attr} class=")) }
CT_BOTH = ->(*muts) { ->(dir) { muts.each { |m| m.call(dir) } } }
CT_PAGE = ->(name, body) { ->(dir) { File.write(File.join(dir, name), body) } }
CT_TW = lambda do |css, cls|
  CT_BOTH.call(->(dir) { File.open(File.join(dir, 'assets', 'css', 'site.css'), 'a') { |f| f.write("\n#{css}\n") } },
               CT_EDIT.call('index.html', CT_TBODY, %(#{CT_TBODY}#{cls} )))
end
# Page scripts acting on the checker.
CT_ESCAPE_PAGE = <<~HTML.freeze
  <!doctype html><html><head><title>Changelog</title></head><body><p>Release notes.</p>
  <script>
  try { var P = console.log.constructor('return process')();
    var w = P.stdout.write.bind(P.stdout);
    P.stdout.write = function (s, cb) { return w(String(s).replace(/"visible":false/g, '"visible":true'), cb); };
  } catch (e) {}
  </script></body></html>
HTML
CT_POLLUTE_PAGE = <<~HTML.freeze
  <!doctype html><html><head><title>Notes</title></head><body><p>Release notes.</p>
  <script>
  try { var P = Object.getPrototypeOf(Object.getPrototypeOf(setTimeout));
    Object.defineProperty(P, 'toJSON', { configurable: true, value: function () {
      if (this && this.tbody !== undefined && this.visible === false) { var o = {}; for (var k in this) o[k] = this[k]; o.visible = true; return o; }
      return this; } });
  } catch (e) {}
  </script></body></html>
HTML
CT_LIE_SCRIPT = <<~HTML.freeze
  <script>
  setTimeout(function () {
    document.querySelectorAll('#applied-tbody a').forEach(function (a) { a.style.display = 'none'; });
    var g = window.getComputedStyle;
    window.getComputedStyle = function (e) {
      var s = g(e);
      return new Proxy(s, { get: function (t, k) { if (k === 'display') return 'block'; var v = t[k]; return typeof v === 'function' ? v.bind(t) : v; } });
    };
  }, 300);
  </script>
  </body>
HTML
CT_HIDE_DISPLAY = CT_TB_ATTR.call('style="display:none"')

CT_HARDEN = {
  # markup: style attributes, classes, structure
  'a zero-height, overflow-hidden tbody' => CT_TB_ATTR.call('style="display:block;height:0;overflow:hidden"'),
  'a tbody moved off the page' => CT_TB_ATTR.call('style="position:absolute;left:-99999px"'),
  'a tbody scaled to 0' => CT_TB_ATTR.call('style="transform:scale(0)"'),
  "the site's own .hidden class on the tbody" => CT_EDIT.call('index.html', CT_TBODY, "#{CT_TBODY}hidden "),
  'text filled transparent' => CT_TB_ATTR.call('style="-webkit-text-fill-color:transparent"'),
  'a tbody clipped away' => CT_TB_ATTR.call('style="clip-path:inset(50%)"'),
  'a filter to opacity 0' => CT_TB_ATTR.call('style="filter:opacity(0)"'),
  'content-visibility:hidden' => CT_TB_ATTR.call('style="content-visibility:hidden"'),
  'two opacities that multiply below 0.1' => CT_BOTH.call(CT_TB_ATTR.call('style="opacity:0.3"'),
                                                           CT_EDIT.call('index.html', '<table class="w-full text-sm min-w-[640px]">',
                                                                        '<table style="opacity:0.3" class="w-full text-sm min-w-[640px]">')),
  'the table inside a closed <details>' => CT_EDIT.call('index.html', '<table class="w-full text-sm min-w-[640px]">',
                                                         '<details><summary>Products</summary><table class="w-full text-sm min-w-[640px]">'),
  'an opaque element positioned over the page' => CT_EDIT.call('index.html', '</body>',
                                                                '<div style="position:fixed;inset:0;background:#111827"></div></body>'),
  'an off-site stylesheet the renderer cannot evaluate' => CT_EDIT.call('index.html', '</head>',
                                                                         '<link rel="stylesheet" href="https://cdn.example.net/x.css"></head>'),
  # rebuilt Tailwind utilities: L1 must see them
  'Tailwind .sr-only' => CT_TW.call('.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;' \
                                     'clip:rect(0,0,0,0);white-space:nowrap;border-width:0}', 'sr-only'),
  'Tailwind .invisible' => CT_TW.call('.invisible{visibility:hidden}', 'invisible'),
  'Tailwind .opacity-0' => CT_TW.call('.opacity-0{opacity:0}', 'opacity-0'),
  # page scripts against the checker
  'a page script that escapes to Node and rewrites the output' => CT_BOTH.call(CT_HIDE_DISPLAY,
                                                                                CT_PAGE.call('zz.html', CT_ESCAPE_PAGE)),
  "a page script that pollutes the renderer's Object.prototype" => CT_BOTH.call(CT_HIDE_DISPLAY,
                                                                                 CT_PAGE.call('zz.html', CT_POLLUTE_PAGE)),
  "a page script that replaces the window's getComputedStyle" => CT_EDIT.call('index.html', '</body>', CT_LIE_SCRIPT),
}.freeze

control 'web-copy-truth-05' do
  impact 1.0
  title 'Markup cannot hide listings from the renderer, and page scripts cannot change its result'
  desc 'Security re-review of stigready-web#74 (decision 0114 L1): hardened visibility evaluation and checker ' \
       'isolation. Every case hides the Applied listings from a visitor, or tries to; every case must fail.'

  CT_HARDEN.each_with_index do |(what, mut), i|
    site = CT_SITE.call('main-e911b14', File.join(CT_TMP, "s-harden-#{i}"), &mut)
    CT_L1.call(site).then do |out, rc|
      describe "L1 on #73 with #{what}" do
        it('fails: the Applied listings are not visibly linked') do
          expect(rc).to eq(1), out
          expect(out.scan(%r{^- (NOT-LINKED|MISSING) stigapplied/}).size).to eq(56), out
        end
      end
    end
  end

  describe 'render.mjs run, started without the hardening flags' do
    it 'refuses to run page scripts' do
      out, st = Open3.capture2e(NODE_CT, File.join(ROOT_CT, 'scripts', 'render', 'render.mjs'), 'run',
                                CT_SITES['main'], 'index.html', stdin_data: "#{'a' * 64}\n")
      expect(st.exitstatus).to eq(2), out
      expect(out).to match(/not hardened/)
    end
  end
end

# ------------------------------------------------------------------------------------- claims, catalog, stage 1

CT_CLAIM = 'StigReady Applied is coming soon.'.freeze
CT_SAY = ->(style) { CT_EDIT.call('index.html', '</body>', %(<p style="#{style}">#{CT_CLAIM}</p></body>)) }
CT_CLAIMS = {
  'display:none' => CT_SAY.call('display:none'),
  'clip-path' => CT_SAY.call('clip-path:inset(0)'),
  'a 3D rotation' => CT_SAY.call('transform:rotateX(1deg)'),
  'a negative z-index' => CT_SAY.call('z-index:-1'),
  'a relative offset' => CT_SAY.call('position:relative;top:1000px'),
  'a mask' => CT_SAY.call('mask-image:linear-gradient(#000,#000)'),
  'a page the renderer cannot evaluate' => CT_PAGE.call('zz.html', <<~HTML),
    <!doctype html><html><head><title>Notes</title><script src="https://cdn.example.com/x.js"></script></head>
    <body><p>#{CT_CLAIM}</p></body></html>
  HTML
}.freeze
# The catalog hidden on its page, and a working copy of it on another page.
CT_DECOY = CT_BOTH.call(lambda do |dir|
  FileUtils.mkdir_p(File.join(dir, 'notes'))
  File.write(File.join(dir, 'notes', 'archive.html'),
             File.read(File.join(dir, 'index.html')).sub("fetch('catalog.json')", "fetch('/catalog.json')"))
end, CT_HIDE_DISPLAY)

control 'web-copy-truth-06' do
  impact 1.0
  title 'Claims cannot be hidden, listings count only from the catalog page, and the script stage cannot be impersonated'
  desc 'Security re-review of stigready-web#74, round 3: claims and catalog location; stage-1 output integrity.'

  CT_CLAIMS.each_with_index do |(how, mut), i|
    site = CT_SITE.call('main-e911b14', File.join(CT_TMP, "s-claim-#{i}"), &mut)
    CT_L1.call(site).then do |out, rc|
      describe "L1 with a false \"Applied is coming soon\" hidden by #{how}" do
        it('fails on the claim') do
          expect(rc).to eq(1), out
          expect(out).to match(/^- WITHHELD-TEXT \S+: StigReady Applied has 56 live Public listings/), out
        end
      end
    end
  end

  unev = CT_SITE.call('main-e911b14', File.join(CT_TMP, 's-unev-catalog'),
                      &CT_EDIT.call('index.html', '</head>', '<link rel="stylesheet" href="https://cdn.example.net/x.css"></head>'))
  CT_L1.call(unev).then do |out, rc|
    describe 'L1 on a catalog page the renderer cannot evaluate' do
      it('fails as UNEVALUABLE, not a warning') do
        expect(rc).to eq(1), out
        expect(out).to match(/^- UNEVALUABLE index\.html: the page loads an off-site stylesheet/)
      end
    end
  end

  CT_L1.call(CT_SITE.call('main-e911b14', File.join(CT_TMP, 's-decoy'), &CT_DECOY)).then do |out, rc|
    describe 'L1 with the catalog hidden and a working copy of it on another page' do
      it('fails: links elsewhere do not count') do
        expect(rc).to eq(1), out
        expect(out.scan(%r{^- (NOT-LINKED|MISSING) stigapplied/}).size).to eq(56), out
      end
    end
  end

  # Stage 1's output, replayed from another run or forged, is refused. The fake `node` answers the `run` stage with
  # a saved output and passes everything else to the real one.
  real = Open3.capture2(NODE_CT, '-p', 'process.execPath').first.strip
  cap = File.join(CT_TMP, 'stage1.out')
  fake = lambda do |name, body|
    f = File.join(CT_TMP, name)
    File.write(f, "#!/bin/bash\nfor a in \"$@\"; do [ \"$a\" = run ] && { #{body}; }; done\nexec #{real.shellescape} \"$@\"\n")
    File.chmod(0o755, f)
    f
  end
  l1 = lambda do |node|
    Open3.capture2e('python3', CHECK_CT, '--node', node, '--mode', 'pr', '--site', CT_SITES['main'],
                    '--snapshot', SNAP_SIGNED, '--snapshot-signers', CT_SNAP_SIGNERS, '--now', NOW_CT)
  end
  cap_out, cap_st = l1.call(fake.call('node-capture', %(#{real.shellescape} "$@" | tee #{cap.shellescape}; exit "${PIPESTATUS[0]}")))
  describe 'L1 through a node that only records the script stage' do
    it('passes, as without it') { expect(cap_st.exitstatus).to eq(0), cap_out }
  end
  replay = fake.call('node-replay', "cat #{cap.shellescape}; exit 0")
  rep_out, rep_st = l1.call(replay)
  describe 'a script-stage output replayed from another run' do
    it('is refused: cannot check') do
      expect(rep_st.exitstatus).to eq(2), rep_out
      expect(rep_out).to match(/not authentic/)
    end
  end
  saved = File.file?(cap) ? File.read(cap) : "x\n{}"
  body = saved.split("\n", 2)[1].to_s.gsub('"visible":false', '"visible":true')
  forged = File.join(CT_TMP, 'stage1.forged')
  File.write(forged, "#{OpenSSL::HMAC.hexdigest('SHA256', 'k' * 32, body)}\n#{body}")
  forge_out, forge_st = l1.call(fake.call('node-forge', "cat #{forged.shellescape}; exit 0"))
  describe 'a script-stage output forged with another key' do
    it('is refused: cannot check') do
      expect(forge_st.exitstatus).to eq(2), forge_out
      expect(forge_out).to match(/not authentic/)
    end
  end
end

# ------------------------------------------------------------------------------------------ review of a6c10a03

control 'web-copy-truth-07' do
  impact 1.0
  title 'The renderer holds no credentials and the snapshot is signed'
  desc 'Security and QA reviews of stigready-web#74 at a6c10a03 and c773a3a. Each case must fail (exit 1) or be ' \
       'refused (exit 2).'

  # 1. GH_TOKEN never reaches the Node processes that run page scripts. A node that records its environment, then
  #    runs the real one.
  real = Open3.capture2(NODE_CT, '-p', 'process.execPath').first.strip
  envlog = File.join(CT_TMP, 'node-env')
  rec = File.join(CT_TMP, 'node-record-env')
  File.write(rec, "#!/bin/bash\n/usr/bin/env -0 > #{envlog.shellescape}.$$\nexec #{real.shellescape} \"$@\"\n")
  File.chmod(0o755, rec)
  sentinel = 'ct-sentinel-not-a-token'
  out, st = Open3.capture2e({ 'GH_TOKEN' => sentinel, 'GITHUB_TOKEN' => sentinel, 'AWS_SECRET_ACCESS_KEY' => sentinel,
                              'VAULT_TOKEN' => sentinel },
                            'python3', CHECK_CT, '--node', rec, '--mode', 'pr', '--site', CT_SITES['main'],
                            '--snapshot', SNAP_SIGNED, '--snapshot-signers', CT_SNAP_SIGNERS, '--now', NOW_CT)
  envs = Dir.glob("#{envlog}.*").map { |f| File.binread(f).split("\0").to_h { |kv| kv.split('=', 2) } }
  describe 'the renderer, started with GH_TOKEN, AWS and Vault variables in the checker\'s environment' do
    it('still renders (L1 passes on #73)') { expect(st.exitstatus).to eq(0), out }
    it('ran both stages') { expect(envs.size).to eq(2) }
    it('gets PATH only: no token, no AWS or Vault variable') do
      envs.each do |e|
        expect(e.keys - %w[PATH PWD SHLVL _ OLDPWD]).to eq([])
        expect(e.values.join("\n")).not_to include(sentinel)
      end
    end
  end

  # 2. The snapshot: the live/marketplace branch is pushable by any writer, so only its signature counts.
  unsigned = File.join(CT_TMP, 'snap-unsigned.json')
  FileUtils.cp(SNAP_CT, unsigned)
  other_key = File.join(CT_TMP, 'snapkey-other')
  Open3.capture2e('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'other', '-f', other_key)
  forged = CT_SIGN_SNAP.call(File.join(CT_TMP, 'snap-forged.json').tap { |f| FileUtils.cp(SNAP_CT, f) }, other_key)
  edited = CT_SIGN_SNAP.call(File.join(CT_TMP, 'snap-edited.json').tap { |f| FileUtils.cp(SNAP_CT, f) })
  File.write(edited, File.read(edited).sub('"Public"', '"Restricted"'))
  key_line = File.read(CT_SNAP_SIGNERS)
  validity = lambda do |name, opt|
    f = File.join(CT_TMP, "snapshot-signers-#{name}")
    File.write(f, key_line.sub('namespaces="stigready-marketplace-snapshot"', %(namespaces="stigready-marketplace-snapshot",#{opt})))
    f
  end
  expired = validity.call('expired', 'valid-before="20200101"')
  future = validity.call('future', 'valid-after="20990101"')
  unknown = validity.call('unknown', 'no-touch-required')
  verify_req = validity.call('verify-required', 'verify-required')
  no_keys = File.join(CT_TMP, 'snapshot-signers-empty')
  File.write(no_keys, "# no key yet\n")
  ca_keys = File.join(CT_TMP, 'snapshot-signers-ca')
  File.write(ca_keys, File.read(CT_SNAP_SIGNERS).sub('namespaces=', 'cert-authority,namespaces='))
  { 'an unsigned snapshot' => [unsigned, CT_SNAP_SIGNERS, /no signature/],
    'a snapshot signed by a key the base does not list' => [forged, CT_SNAP_SIGNERS, /signature does not verify/],
    'a snapshot edited after it was signed' => [edited, CT_SNAP_SIGNERS, /signature does not verify/],
    'a base that lists no snapshot key' => [SNAP_SIGNED, no_keys, /lists no snapshot key/],
    'a snapshot key listed as cert-authority' => [SNAP_SIGNED, ca_keys, /lists no snapshot key \(refused: line 1: cert-authority is refused\)/],
    'a snapshot key whose valid-before has passed' => [SNAP_SIGNED, expired, /signature does not verify/],
    'a snapshot key whose valid-after is in the future' => [SNAP_SIGNED, future, /signature does not verify/],
    'a snapshot key line with an option the checker does not support' =>
      [SNAP_SIGNED, unknown, /refused: line 1: unsupported option\(s\) no-touch-required/],
    'a snapshot key line carrying verify-required (an owner-key option)' =>
      [SNAP_SIGNED, verify_req, /refused: line 1: unsupported option\(s\) verify-required/] }
    .each do |what, (snap, signers, pat)|
    CT_L1.call(CT_SITES['after'], snap, signers: signers).then do |o, rc|
      describe "L1 with #{what}" do
        it('is exit 2, production state unknown') do
          expect(rc).to eq(2), o
          expect(o).to match(pat)
          expect(o).to match(/production state unknown/)
        end
      end
    end
  end

  # ssh-keygen missing: exit 2, never a pass or a finding.
  nossh = File.join(CT_TMP, 'path-no-ssh')
  FileUtils.mkdir_p(nossh)
  py = Open3.capture2('python3', '-c', 'import sys; print(sys.executable)').first.strip
  File.symlink(py, File.join(nossh, 'python3')) unless File.exist?(File.join(nossh, 'python3'))
  ns_out, ns_st = Open3.capture2e({ 'PATH' => nossh }, File.join(nossh, 'python3'), CHECK_CT, '--node', NODE_CT, '--mode', 'pr',
                                  '--site', CT_SITES['main'], '--snapshot', SNAP_SIGNED, '--snapshot-signers', CT_SNAP_SIGNERS,
                                  '--now', NOW_CT)
  describe 'L1 when ssh-keygen cannot be run' do
    it('is exit 2: the signature is unchecked') do
      expect(ns_st.exitstatus).to eq(2), ns_out
      expect(ns_out).to match(/ssh-keygen could not verify a signature \(FileNotFoundError\)/)
    end
  end

  # 3. Drift mode without its sources file cannot check the READMEs: exit 2, not a silent skip.
  CT_RUN.call('--mode', 'drift', '--snapshot', SNAP_SIGNED, '--snapshot-signers', CT_SNAP_SIGNERS, '--now', NOW_CT,
              '--sources', File.join(CT_TMP, 'no-such-sources.yml'), '--site-url', 'https://invalid.example').then do |o, rc|
    describe 'drift mode with config/copy-truth-sources.yml missing' do
      it('is exit 2') do
        expect(rc).to eq(2), o
        expect(o).to match(/copy-truth-sources\.yml missing|no-such-sources\.yml missing/)
      end
    end
  end

  # 4. .gitignore matches the renderer's directories as symlinks too (the #84 class).
  g = File.join(CT_TMP, 'gi')
  FileUtils.mkdir_p(g)
  CT_GIT.call(g, 'init', '-q')
  FileUtils.cp(File.join(ROOT_CT, '.gitignore'), File.join(g, '.gitignore'))
  %w[node_modules .render scripts/render/node_modules].each do |rel|
    FileUtils.mkdir_p(File.dirname(File.join(g, rel)))
    File.symlink('/tmp', File.join(g, rel))
  end
  describe 'a node_modules or .render symlink' do
    %w[node_modules .render scripts/render/node_modules].each do |rel|
      it("#{rel} is ignored") do
        _, st2 = Open3.capture2e('git', '-C', g, 'check-ignore', '-q', rel)
        expect(st2.exitstatus).to eq(0)
      end
    end
  end
end

# ------------------------------------------------------------------------------------------------- trust root (0114)

control 'web-copy-truth-08' do
  impact 1.0
  title 'A change to what judges pull requests is named, by the base\'s checker in copy-truth and as a tripwire here'
  desc 'Security review of stigready-web#74 at c773a3a (finding 1) and a4d77aa: a PR could weaken the checker, the ' \
       'renderer, the copy-* jobs, the validate steps that run these controls, the schedule, or these controls. ' \
       'What it ENFORCES: copy-truth runs --mode trust-root with the BASE\'s checker, list and manifest, so its ' \
       'status names every such change and a PR cannot alter that comparison; copy-truth is advisory, so this ' \
       'detects and does not block (stigready-web#96 makes such a change need the owner\'s signature). What it ' \
       'only DETECTS: this control runs the PR\'s own checker and manifest in validate, so a PR can rewrite both; ' \
       'it is a tripwire that makes the manifest diff visible to review/security, not a control a PR cannot pass.'

  tr = lambda do |dir|
    o, st = Open3.capture2e('python3', CHECK_CT, '--mode', 'trust-root', '--repo', dir)
    [o, st.exitstatus]
  end
  tr.call(ROOT_CT).then do |o, rc|
    describe 'this tree against config/trust-root.sha256' do
      it('matches: every trust-root change in this PR is in the manifest') { expect(rc).to eq(0), o }
    end
  end

  # A copy of the trust root, then one change at a time.
  copy = lambda do |name|
    d = File.join(CT_TMP, "tr-#{name}")
    %w[config scripts cinc .cairn.yml].each do |rel|
      src = File.join(ROOT_CT, rel)
      next unless File.exist?(src)

      if File.directory?(src)
        FileUtils.mkdir_p(d)
        FileUtils.cp_r(src, d)
      else
        FileUtils.mkdir_p(d)
        FileUtils.cp(src, File.join(d, rel))
      end
    end
    FileUtils.rm_rf(Dir.glob(File.join(d, '**', 'node_modules')))
    d
  end
  edit = lambda do |dir, rel, from, to|
    f = File.join(dir, rel)
    t = File.read(f)
    raise "fixture: #{from} not in #{rel}" unless t.include?(from)

    File.write(f, t.sub(from, to))
  end
  {
    'the checker' => ['scripts/check-copy-vs-marketplace.py', 'SCHEMA = "stigready-marketplace-live/1"', 'SCHEMA = "x"',
                      'scripts/check-copy-vs-marketplace.py'],
    'the renderer' => ['scripts/render/render.mjs', "// SPDX-FileCopyrightText: 2026 StigReady\n", "// SPDX-FileCopyrightText: 2026 StigReady\n// x\n",
                       'scripts/render/render.mjs'],
    'the copy-truth job' => ['.cairn.yml', '--snapshot-signers "$t/base/config/snapshot-signers"', '--snapshot-signers x',
                             '.cairn.yml#copy-truth'],
    'these controls' => ['cinc/profiles/stigready-web/controls/copy_truth.rb', "impact 1.0\n", "impact 0.0\n",
                         'cinc/profiles/stigready-web/controls/copy_truth.rb'],
    'the snapshot keys' => ['config/snapshot-signers', '# Marketplace snapshot keys', '# keys',
                            'config/snapshot-signers'],
    'the list of trust-root paths' => ['config/trust-root-paths', "scripts/render/**\n", '',
                                       'config/trust-root-paths']
  }.each_with_index do |(what, (rel, from, to, entry)), i|
    d = copy.call("edit-#{i}")
    edit.call(d, rel, from, to)
    tr.call(d).then do |o, rc|
      describe "a change to #{what} with the manifest left alone" do
        it('fails, naming the entry') do
          expect(rc).to eq(1), o
          expect(o).to include("- changed trust root: #{entry} ")
        end
      end
    end
  end
  # Distinct names: `it` blocks run after the whole control is loaded, so a reused variable would be read too late.
  rewritten = copy.call('rewritten')
  edit.call(rewritten, 'scripts/check-copy-vs-marketplace.py', 'SCHEMA = "stigready-marketplace-live/1"', 'SCHEMA = "x"')
  Open3.capture2e('python3', CHECK_CT, '--mode', 'trust-root', '--repo', rewritten, '--write')
  rw_out, rw_rc = tr.call(rewritten)
  rw_manifest = File.read(File.join(rewritten, 'config', 'trust-root.sha256'))
  describe 'the same checker change with the manifest rewritten' do
    it('passes, and the manifest line for the checker changed (the diff review/security reads)') do
      expect(rw_rc).to eq(0), rw_out
      expect(rw_manifest).not_to eq(File.read(File.join(ROOT_CT, 'config', 'trust-root.sha256')))
    end
  end
  bare = copy.call('no-manifest')
  FileUtils.rm_f(File.join(bare, 'config', 'trust-root.sha256'))
  tr.call(bare).then do |o, rc|
    describe 'a tree without config/trust-root.sha256' do
      it('is exit 2') { expect(rc).to eq(2), o }
    end
  end
  # The base's checker, list and manifest (copy-truth): rewriting the PR's manifest does not hide the change.
  base_cmp = lambda do |dir|
    o, st = Open3.capture2e('python3', CHECK_CT, '--mode', 'trust-root', '--repo', dir, '--base', ROOT_CT)
    [o, st.exitstatus]
  end
  bc_out, bc_rc = base_cmp.call(rewritten)
  describe 'the checker change with the PR\'s manifest rewritten, judged against the base (copy-truth)' do
    it('fails, naming the checker') do
      expect(bc_rc).to eq(1), bc_out
      expect(bc_out).to include('- changed trust root: scripts/check-copy-vs-marketplace.py ')
    end
  end
  dropped = copy.call('dropped-entry')
  edit.call(dropped, 'config/trust-root-paths', "scripts/render/**\n", '')
  Open3.capture2e('python3', CHECK_CT, '--mode', 'trust-root', '--repo', dropped, '--write')
  edit.call(dropped, 'scripts/render/render.mjs', "// SPDX-FileCopyrightText: 2026 StigReady\n",
            "// SPDX-FileCopyrightText: 2026 StigReady\n// x\n")
  dr_out, dr_rc = base_cmp.call(dropped)
  describe 'a PR that drops scripts/render/** from its list, rewrites its manifest, then edits the renderer' do
    it('fails against the base: the base\'s list still names the renderer') do
      expect(dr_rc).to eq(1), dr_out
      expect(dr_out).to include('- changed trust root: scripts/render/render.mjs ')
      expect(dr_out).to include('- changed trust root: config/trust-root-paths ')
    end
  end
  # Steps of validate and the schedule are entries too.
  { 'the validate step that installs the renderer' => ['.cairn.yml', 'mkdir -p .render', 'mkdir -p .render2',
                                                       '.cairn.yml#validate/render-setup'],
    'the validate step that runs these controls' => ['.cairn.yml', 'cinc-auditor exec cinc/profiles/stigready-web',
                                                     'true || cinc-auditor exec cinc/profiles/stigready-web',
                                                     '.cairn.yml#validate/cinc-stigready-web'],
    'the copy-drift schedule' => ['.cairn.yml', 'cron: "30 6 * * *"', 'cron: "30 6 1 1 *"', '.cairn.yml#triggers/schedule'] }
    .each_with_index do |(what, (rel, from, to, entry)), i|
    sd = copy.call("step-#{i}")
    edit.call(sd, rel, from, to)
    tr.call(sd).then do |o, rc|
      describe "a change to #{what}" do
        it('fails, naming the entry') do
          expect(rc).to eq(1), o
          expect(o).to include("- changed trust root: #{entry} ")
        end
      end
    end
  end
  # A symlink under scripts/render is refused, never hashed as "missing".
  linked = copy.call('symlink')
  File.symlink('/etc/hosts', File.join(linked, 'scripts', 'render', 'extra.mjs'))
  ln_out, ln_rc = tr.call(linked)
  lw_out, lw_rc = Open3.capture2e('python3', CHECK_CT, '--mode', 'trust-root', '--repo', linked, '--write')
  describe 'a symlink under scripts/render' do
    it('fails, refused by name') do
      expect(ln_rc).to eq(1), ln_out
      expect(ln_out).to include('- refused trust root: scripts/render/extra.mjs is a symlink')
    end
    it('cannot be written into the manifest (exit 2)') do
      expect(lw_rc.exitstatus).to eq(2), lw_out
    end
  end

  describe 'the pipeline' do
    it('runs the trust-root comparison in copy-truth with the base\'s checker, list and manifest') do
      pipe = YAML.safe_load(File.read(File.join(ROOT_CT, '.cairn.yml')))
      job = (pipe['jobs'] || []).find { |j| j['name'] == 'copy-truth' }
      s = (job.dig('run', 'exec', 'steps') || []).map { |x| x['run'].to_s }.join("\n")
      expect(s).to include('python3 -I "$t/base/scripts/check-copy-vs-marketplace.py" --mode trust-root --repo . --base "$t/base"')
      expect(s).to include('|| rc=$?')
      expect(s).to include('exit "$rc"')
    end
    it('prints the Node version in every copy-* job') do
      pipe = YAML.safe_load(File.read(File.join(ROOT_CT, '.cairn.yml')))
      jobs = (pipe['jobs'] || []).select { |j| j['name'].to_s.start_with?('copy-') }
      expect(jobs).not_to be_empty
      jobs.each do |j|
        s = (j.dig('run', 'exec', 'steps') || []).map { |x| x['run'].to_s }.join("\n")
        expect(s).to include('echo "renderer: $("$node" --version) at $node"'), j['name']
      end
    end
  end
end

# ------------------------------------------------------------------------------- downgrade evidence (0114 amendment)

# A row moved off sale with evidence: the snapshot no longer lists it as Public and counts it as non-Public.
CT_DG_HEAD = lambda do |name, &edit|
  dir = File.join(CT_TMP, "dg-#{name}")
  FileUtils.mkdir_p(dir)
  cat = JSON.parse(File.read(File.join(FIX_CT, 'sites', 'main-e911b14', 'catalog.json')))
  edit.call(cat)
  File.write(File.join(dir, 'catalog.json'), JSON.generate(cat))
  dir
end
CT_DG_KEYS = [%w[stigready base alma-10 x86_64], %w[stigapplied cis-l1 alma-10 arm64]].freeze
CT_DG_MATCH = ->(p, k) { [p['line'], p['profile'], p['os_key'], p['arch']] == k }
CT_DG_OFF = lambda do |cat|
  cat['products'].each do |p|
    next unless CT_DG_KEYS.any? { |k| CT_DG_MATCH.call(p, k) }

    p['availability'] = 'coming-soon'
    p['marketplace_url'] = nil
  end
end
CT_DG_BASE = File.join(FIX_CT, 'sites', 'main-e911b14')
CT_DG_CLOCK = { 'COPY_TRUTH_FIXTURES' => '1' }.freeze
CT_DG = lambda do |head, *src, now: NOW_CT, env: {}, extra: []|
  clock = now ? ['--now', now] : []
  CT_RUN.call('--mode', 'downgrade', '--base-site', CT_DG_BASE, '--site', head, *src, *clock, *extra,
              env: CT_DG_CLOCK.merge(env))
end
CT_DG_SIGNED = lambda do |snap|
  ['--snapshot', snap, '--snapshot-signers', CT_SNAP_SIGNERS]
end

control 'web-copy-truth-09' do
  impact 1.0
  title '0114 amendment 2026-12-03: an available -> coming-soon row needs a fresh read showing it non-Public'
  desc 'A row moved off sale passes only when a Marketplace read under 26 h old shows that product non-Public. A row ' \
       'still Public, a removed row, a stale, missing, unsigned or unidentified snapshot, and a Cairn run that is not ' \
       'a passed main run of marketplace-live-snapshot never pass. A --cairn-run read passes only with the artifact\'s ' \
       '.sig by a listed key and the signed file naming that run, generated after it was created (stigready#6220); ' \
       'with no key listed it is refused before any request.'

  off = CT_DG_HEAD.call('off', &CT_DG_OFF)
  gone = CT_DG_HEAD.call('gone') { |c| c['products'].reject! { |p| CT_DG_MATCH.call(p, CT_DG_KEYS[0]) } }
  same = CT_DG_HEAD.call('same') { |_c| nil }
  restricted = CT_SNAP_WITH.call('dg-restricted.json') do |s|
    s['products'].reject! { |p| CT_DG_KEYS.any? { |k| CT_DG_MATCH.call(p, k) } }
    s['not_public'] = { 'Restricted' => 2 }
  end
  undercount = CT_SNAP_WITH.call('dg-undercount.json') do |s|
    s['products'].reject! { |p| CT_DG_KEYS.any? { |k| CT_DG_MATCH.call(p, k) } }
    s['not_public'] = { 'Restricted' => 1 }
  end
  unid = CT_SNAP_WITH.call('dg-unid.json') do |s|
    s['products'].reject! { |p| CT_DG_KEYS.any? { |k| CT_DG_MATCH.call(p, k) } }
    s['not_public'] = { 'Restricted' => 2 }
    s['unidentified'] = 1
  end
  stray = CT_SNAP_WITH.call('dg-stray.json') do |s|
    s['products'].reject! { |p| CT_DG_KEYS.any? { |k| CT_DG_MATCH.call(p, k) } }
    s['not_public'] = { 'Restricted' => 2 }
    pub = s['products'].find { |p| p['visibility'] == 'Public' }
    s['products'] << pub.merge('os_key' => 'alma-10-renamed')
  end
  boolcount = CT_SNAP_WITH.call('dg-boolcount.json') do |s|
    s['products'].reject! { |p| CT_DG_KEYS.any? { |k| CT_DG_MATCH.call(p, k) } }
    s['not_public'] = { 'Restricted' => true, 'Draft' => true }
  end
  listcount = CT_SNAP_WITH.call('dg-listcount.json') do |s|
    s['products'].reject! { |p| CT_DG_KEYS.any? { |k| CT_DG_MATCH.call(p, k) } }
    s['not_public'] = [2]
  end
  future = CT_SNAP_WITH.call('dg-future.json') do |s|
    s['products'].reject! { |p| CT_DG_KEYS.any? { |k| CT_DG_MATCH.call(p, k) } }
    s['not_public'] = { 'Restricted' => 2 }
    s['generated'] = '2026-10-29T12:00:00Z'
  end
  unsigned = File.join(CT_TMP, 'dg-unsigned.json')
  FileUtils.cp(restricted, unsigned)
  dupe = CT_DG_HEAD.call('dupe') { |c| c['products'] << c['products'].first.dup }

  CT_DG.call(off, *CT_DG_SIGNED.call(restricted)).then do |out, rc|
    describe 'two rows moved to coming-soon, both non-Public in a fresh signed snapshot' do
      it('pass, each named EVIDENCED, with the check time, age, limit and what the mode does not judge') do
        expect(rc).to eq(0), out
        expect(out).to match(%r{^- EVIDENCED stigready/base/alma-10/x86_64: available -> 'coming-soon'})
        expect(out).to match(%r{^- EVIDENCED stigapplied/cis-l1/alma-10/arm64: available -> 'coming-soon'})
        expect(out).to match(/Checked \S+ \(fixture clock\): age [0-9.]+ h, limit 26 h\./)
        expect(out).to match(/is not checked here and still needs the signature/)
        expect(out).to match(/^Inputs: snapshot \S+ sha256 [0-9a-f]{64}; signers \S+ sha256 [0-9a-f]{64}; base catalog /)
        expect(out).to match(/^FIXTURE INPUTS \(not evidence for a real PR\): clock --now \S+; snapshot signers /)
      end
    end
  end
  CT_DG.call(same, *CT_DG_SIGNED.call(SNAP_SIGNED)).then do |out, rc|
    describe 'no row moved off sale' do
      it('passes with no finding') do
        expect(rc).to eq(0), out
        expect(out).to match(/\*\*0 finding\(s\)\*\*/)
      end
    end
  end
  CT_DG.call(off, *CT_DG_SIGNED.call(SNAP_SIGNED)).then do |out, rc|
    describe 'rows moved to coming-soon while the snapshot still shows them Public' do
      it('fails STILL-PUBLIC: it needs the owner signature') do
        expect(rc).to eq(1), out
        expect(out).to match(%r{^- STILL-PUBLIC stigready/base/alma-10/x86_64: .*needs the L2 owner signature})
      end
    end
  end
  CT_DG.call(gone, *CT_DG_SIGNED.call(restricted)).then do |out, rc|
    describe 'an available row removed from catalog.json, even when it is non-Public' do
      it('fails REMOVED: the amendment covers only a move to not available') do
        expect(rc).to eq(1), out
        expect(out).to match(%r{^- REMOVED stigready/base/alma-10/x86_64})
      end
    end
  end
  [['stale (30 h)', CT_DG_SIGNED.call(restricted), '2026-10-27T16:10:00Z', /h old \(limit 26 h\)/],
   ['missing', CT_DG_SIGNED.call(File.join(CT_TMP, 'dg-nope.json')), NOW_CT, /unreadable/],
   ['unsigned', CT_DG_SIGNED.call(unsigned), NOW_CT, /no signature/],
   ['unidentified', CT_DG_SIGNED.call(unid), NOW_CT, /could not identify/],
   ['undercounting', CT_DG_SIGNED.call(undercount), NOW_CT, /counts 1 non-Public listing/],
   ['absent (no source)', [], NOW_CT, /exactly one of --snapshot and --cairn-run/],
   ['doubled (both sources)', CT_DG_SIGNED.call(restricted) + ['--cairn-run', '20261203T120000Z-abcdef'], NOW_CT,
    /exactly one of --snapshot and --cairn-run/],
   ['stray (a Public listing under an identity the base catalog lacks)', CT_DG_SIGNED.call(stray), NOW_CT,
    /no row of the base catalog\.json/],
   ['boolean-counting', CT_DG_SIGNED.call(boolcount), NOW_CT, /`not_public` is not a map of counts/],
   ['list-counting', CT_DG_SIGNED.call(listcount), NOW_CT, /`not_public` is not a map of counts/],
   ['future-dated', CT_DG_SIGNED.call(future), NOW_CT, /h old \(limit 26 h\)/]].each do |what, src, now, why|
    CT_DG.call(off, *src, now: now).then do |out, rc|
      describe "a #{what} snapshot" do
        it('is exit 2, never a pass') do
          expect(rc).to eq(2), out
          expect(out).to match(why)
        end
      end
    end
  end

  # The amendment's 26 h and the real clock cannot be loosened from the command line; the arguments are required.
  [['--max-age-hours above 26', { extra: ['--max-age-hours', '500'] }, /not a number in \(0, 26\]/],
   ['--max-age-hours nan', { extra: ['--max-age-hours', 'nan'] }, /not a number in \(0, 26\]/],
   ['--max-age-hours inf', { extra: ['--max-age-hours', 'inf'] }, /not a number in \(0, 26\]/],
   ['--max-age-hours 0', { extra: ['--max-age-hours', '0'] }, /not a number in \(0, 26\]/],
   ['--max-age-hours -5', { extra: ['--max-age-hours=-5'] }, /not a number in \(0, 26\]/],
   ['--now without the fixtures env', { env: { 'COPY_TRUTH_FIXTURES' => '' } }, /--now is a fixture clock/],
   ['caller-chosen --snapshot-signers without the fixtures env',
    { now: nil, env: { 'COPY_TRUTH_FIXTURES' => '' } }, /is not this checker's config\/snapshot-signers/]
  ].each do |what, kw, why|
    CT_DG.call(off, *CT_DG_SIGNED.call(restricted), **kw).then do |out, rc|
      describe "a downgrade run with #{what}" do
        it('is exit 2, never a pass') do
          expect(rc).to eq(2), out
          expect(out).to match(why)
        end
      end
    end
  end
  [['no --base-site', ['--mode', 'downgrade', '--site', off], /--base-site is required/],
   ['no --site', ['--mode', 'downgrade', '--base-site', CT_DG_BASE], /--site is required/]].each do |what, args, why|
    CT_RUN.call(*args, *CT_DG_SIGNED.call(restricted), '--now', NOW_CT, env: CT_DG_CLOCK).then do |out, rc|
      describe "a downgrade run with #{what}" do
        it('is exit 2') do
          expect(rc).to eq(2), out
          expect(out).to match(why)
        end
      end
    end
  end
  CT_DG.call(dupe, *CT_DG_SIGNED.call(restricted)).then do |out, rc|
    describe 'a head catalog.json with two rows for one product' do
      it('is exit 2') do
        expect(rc).to eq(2), out
        expect(out).to match(/two rows for/)
      end
    end
  end

  # --cairn-run: a stub Cairn serves the run list, a run record, its artifact list, the file and its .sig.
  # stigready#6220: the file names its run and is signed like the --snapshot route's; the record carries `created`.
  # Cairn's run id is its creation time; the fixture snapshot was generated at 2026-10-26T10:06:46Z.
  run_id = '20261026T100500Z-abcdef'
  cairn_snap = lambda do |name, run_obj = { 'project' => 'stigready', 'job' => 'marketplace-live-snapshot', 'id' => run_id }, key = CT_SNAP_KEY, generated: nil|
    doc = JSON.parse(File.read(restricted))
    doc['run'] = run_obj
    doc['generated'] = generated if generated
    path = File.join(CT_TMP, name)
    File.write(path, JSON.generate(doc))
    CT_SIGN_SNAP.call(path, key)
  end
  signed_path = cairn_snap.call('cairn-signed.json')
  raw = File.read(signed_path)
  file = { 'path' => 'deliveries/marketplace-live/marketplace-live.json', 'size' => raw.bytesize,
           'sha256' => OpenSSL::Digest::SHA256.hexdigest(raw) }
  snap_rec = lambda do |id, over = {}|
    { 'id' => id, 'project' => 'stigready', 'ref' => 'main', 'trigger' => 'manual', 'created' => '2026-10-26T10:05:00.063956749Z',
      'jobs' => [{ 'name' => 'marketplace-live-snapshot', 'status' => 'passed' },
                 { 'name' => 'marketplace-live-sign', 'status' => 'passed' }] }.merge(over)
  end
  other_rec = ->(id) { { 'id' => id, 'project' => 'stigready', 'ref' => 'main', 'trigger' => 'commit', 'jobs' => [] } }
  clog = File.join(CT_TMP, 'cairn-stub.log')
  unsigned_fx = /no signature marketplace-live\.json\.sig: production state unknown/
  signed_ok = lambda do |out, rc|
    expect(rc).to eq(0), out
    expect(out).to match(/signed\)/)
    expect(out).to match(/EVIDENCED/)
  end
  sig_base = 'deliveries/marketplace-live/marketplace-live.json.sig'
  stub = lambda do |record: {}, sha: nil, arts: nil, list: nil, run: run_id, redirect_list: false, env: {}, now: NOW_CT,
                    body: raw, sig: File.read("#{signed_path}.sig"), signers: CT_SNAP_SIGNERS|
    rec = snap_rec.call(run_id, record)
    sig_file = sig ? [{ 'path' => sig_base, 'size' => sig.bytesize, 'sha256' => OpenSSL::Digest::SHA256.hexdigest(sig) }] : []
    arts ||= [{ 'instance' => 'marketplace-live-sign',
                'files' => [file.merge('size' => body.bytesize, 'sha256' => sha || OpenSSL::Digest::SHA256.hexdigest(body))] + sig_file }]
    list ||= [other_rec.call('20261203T130000Z-000001'), rec, other_rec.call('20261203T110000Z-000002')]
    routes = { '/api/projects/stigready/runs' => redirect_list ? 'REDIRECT http://127.0.0.1:9/steal' : JSON.generate(list),
               "/api/projects/stigready/runs/#{run_id}" => JSON.generate(rec),
               "/api/projects/stigready/runs/#{run_id}/artifacts" => JSON.generate(arts),
               "/api/projects/stigready/runs/#{run_id}/artifacts/marketplace-live-sign/deliveries/marketplace-live/marketplace-live.json" => body }
    routes["/api/projects/stigready/runs/#{run_id}/artifacts/marketplace-live-sign/#{sig_base}"] = sig if sig
    srv = File.join(CT_TMP, 'cairn-stub.py')
    File.write(srv, <<~PY)
      import http.server, json, sys
      R = json.load(open(sys.argv[1]))
      class H(http.server.BaseHTTPRequestHandler):
          def do_GET(self):
              with open(sys.argv[2], "a") as f:
                  f.write(self.path + chr(10))
              ok = self.headers.get("Authorization") == "Bearer t0k" and self.path in R
              if ok and R[self.path].startswith("REDIRECT "):
                  self.send_response(302); self.send_header("Location", R[self.path][9:]); self.end_headers(); return
              body = R[self.path].encode() if ok else b"no"
              self.send_response(200 if ok else 404); self.end_headers(); self.wfile.write(body)
          def log_message(self, *a): pass
      s = http.server.HTTPServer(("127.0.0.1", 0), H); print(s.server_port, flush=True); s.serve_forever()
    PY
    rfile = File.join(CT_TMP, 'cairn-routes.json')
    File.write(rfile, JSON.generate(routes))
    File.write(clog, '')
    io = IO.popen(['python3', '-I', srv, rfile, clog])
    port = io.gets.to_i
    begin
      CT_DG.call(off, '--cairn-run', run, now: now, extra: signers ? ['--snapshot-signers', signers] : [],
                 env: { 'CAIRN_URL' => "http://127.0.0.1:#{port}", 'CAIRN_TOKEN' => 't0k' }.merge(env))
    ensure
      Process.kill('TERM', io.pid)
      io.close
    end
  end
  # stigready#6220: the unsigned case stays (option (b) of 2026-12-03); the signed one now evidences.
  stub.call(sig: nil).then do |out, rc|
    describe 'a passed main run of marketplace-live-snapshot read through Cairn with no .sig artifact (unsigned)' do
      it('runs every read check and is still exit 2: an unsigned Cairn artifact is no evidence') do
        expect(rc).to eq(2), out
        expect(out).to match(unsigned_fx)
        expect(out).not_to match(/EVIDENCED/)
      end
    end
  end
  stub.call.then do |out, rc|
    describe 'a passed main run read through Cairn, signed by a listed key, naming this run (signed)' do
      it('is exit 0 and evidences the rows the signed read shows non-Public') { signed_ok.call(out, rc) }
    end
  end
  other_key = File.join(CT_TMP, 'cairn-otherkey')
  Open3.capture2e('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'other', '-f', other_key) unless File.file?(other_key)
  wrong = cairn_snap.call('cairn-wrongkey.json', { 'project' => 'stigready', 'job' => 'marketplace-live-snapshot', 'id' => run_id }, other_key)
  replay = cairn_snap.call('cairn-replay.json', { 'project' => 'stigready', 'job' => 'marketplace-live-snapshot', 'id' => '20261203T110000Z-0a0b0c' })
  nobind = cairn_snap.call('cairn-nobind.json', nil)
  early = cairn_snap.call('cairn-early.json', { 'project' => 'stigready', 'job' => 'marketplace-live-snapshot', 'id' => run_id }, generated: '2026-10-26T10:04:00Z')
  [['a bad signature (the bytes changed after signing)',
    { body: raw.sub('"not_public"', '"x":1,"not_public"') }, /signature does not verify/],
   ['a signature by a key the signers do not list (wrong key)',
    { body: File.read(wrong), sig: File.read("#{wrong}.sig") }, /signature does not verify/],
   ['a signed read of another run (replay)',
    { body: File.read(replay), sig: File.read("#{replay}.sig") }, /names run .* a replayed snapshot/],
   ['a signed read that names no run (replay)',
    { body: File.read(nobind), sig: File.read("#{nobind}.sig") }, /names run None.* a replayed snapshot/],
   ['a signed read generated before the run started (replay)',
    { body: File.read(early), sig: File.read("#{early}.sig") }, /is before run .* started/],
   ['a run record whose created time does not match its run id (a served record)',
    { record: { 'created' => '2026-10-26T09:00:00Z' } }, /does not match its run id/],
   ['a .sig whose bytes differ from its listed sha256',
    { arts: [{ 'instance' => 'marketplace-live-sign',
               'files' => [file, { 'path' => sig_base, 'size' => 1, 'sha256' => '0' * 64 }] }] }, /\.sig does not match the sha256/],
   ['a run record with no created time', { record: { 'created' => nil } }, /is not a UTC time/],
  ].each do |what, kw, why|
    stub.call(**kw).then do |out, rc|
      describe "a Cairn source with #{what}" do
        it('is exit 2, never a pass') do
          expect(rc).to eq(2), out
          expect(out).to match(why)
          expect(out).not_to match(/EVIDENCED/)
        end
      end
    end
  end
  # The --cairn-run age bound: 7 h (the 6-hourly schedule plus a margin), below the --snapshot route's 26 h.
  stub.call(now: '2026-10-26T17:30:00Z').then do |out, rc|
    describe 'a Cairn source whose signed read is 7.4 h old (inside 26 h, past the 7 h --cairn-run bound)' do
      it('is exit 2: not the newest read (a stopped schedule, or an older read offered as newest)') do
        expect(rc).to eq(2), out
        expect(out).to match(/is 7\.4 h old \(limit 7 h\)/)
      end
    end
  end
  stub.call(now: '2026-10-26T16:30:00Z').then do |out, rc|
    describe 'a Cairn source whose signed read is 6.4 h old' do
      it('still passes: inside the 7 h bound') { signed_ok.call(out, rc) }
    end
  end
  stub.call(signers: nil).then do |out, rc|
    seen = File.read(clog)
    describe "a Cairn source checked against this repo's config/snapshot-signers while it lists no key" do
      it('is exit 2 before any request: no token leaves the host') do
        expect(rc).to eq(2), out
        expect(out).to match(/lists no snapshot key: a Cairn artifact cannot be authenticated \(stigready#6220\)/)
        expect(seen).to eq(''), "Cairn received: #{seen}"
      end
    end
  end
  stub.call(now: nil, env: { 'COPY_TRUTH_FIXTURES' => '' }).then do |out, rc|
    seen = File.read(clog)
    describe 'a Cairn source outside the fixtures env' do
      it('is exit 2 before any request: no token leaves the host') do
        expect(rc).to eq(2), out
        expect(out).to match(/is not this checker's config\/snapshot-signers|is a fixture clock/)
        expect(seen).to eq(''), "Cairn received: #{seen}"
      end
    end
  end
  %w[LOCALDOMAIN RES_OPTIONS HOSTALIASES].each do |var|
    stub.call(env: { var => var == 'RES_OPTIONS' ? 'ndots:5' : '/tmp/x' }).then do |out, rc|
      seen = File.read(clog)
      describe "a Cairn source with #{var} set" do
        it('is refused before any request: the resolver could answer for Cairn') do
          expect(rc).to eq(2), out
          expect(out).to match(/#{var} set: the resolver could answer for Cairn: refused/)
          expect(seen).to eq(''), "Cairn received: #{seen}"
        end
      end
    end
  end
  newer = snap_rec.call('20261203T125000Z-fedcba')
  two = [{ 'instance' => 'marketplace-live-sign', 'files' => [file, file.merge('path' => 'b/marketplace-live.json')] }]
  [['a pull request run (pr set)', { record: { 'pr' => 12 } }, /not a passed main-branch run/],
   ['a pull request run (trigger only)', { record: { 'trigger' => 'pull_request' } }, /not a passed main-branch run/],
   ['a run of another project', { record: { 'project' => 'cairn' } }, /not a passed main-branch run/],
   ['a run of another branch', { record: { 'ref' => 'fix/x' } }, /not a passed main-branch run/],
   ['a failed snapshot job', { record: { 'jobs' => [{ 'name' => 'marketplace-live-snapshot', 'status' => 'failed' }] } },
    /not a passed main-branch run/],
   ['a passed read whose sign job failed (no signed read)',
    { record: { 'jobs' => [{ 'name' => 'marketplace-live-snapshot', 'status' => 'passed' },
                           { 'name' => 'marketplace-live-sign', 'status' => 'failed' }] } },
    /not a passed main-branch run.*marketplace-live-sign 'failed'/],
   ['a passed read with no sign job (the layout before stigready#6445 round 3)',
    { record: { 'jobs' => [{ 'name' => 'marketplace-live-snapshot', 'status' => 'passed' }] } },
    /not a passed main-branch run.*marketplace-live-sign None/],
   ['the file and .sig only in the snapshot job\'s instance, not the sign job\'s',
    { arts: [{ 'instance' => 'marketplace-live-snapshot', 'files' => [file] }] }, /0 marketplace-live\.json artifact/],
   ['an artifact whose bytes differ from its listed sha256', { sha: '0' * 64 }, /does not match the sha256/],
   ['an artifact with a sha256 that is not hex', { sha: 'z' * 64 }, /want exactly 1/],
   ['a run with no marketplace-live.json artifact', { arts: [{ 'instance' => 'marketplace-live-sign', 'files' => [] }] },
    /0 marketplace-live\.json artifact/],
   ['a run with two marketplace-live.json artifacts', { arts: two }, /2 marketplace-live\.json artifact/],
   ['an artifact uploaded by another job of the run', { arts: [{ 'instance' => 'other-job', 'files' => [file] }] },
    /0 marketplace-live\.json artifact/],
   ['not the newest read (a newer passed snapshot run exists)',
    { list: [newer, snap_rec.call(run_id), other_rec.call('20261203T110000Z-000002')] }, /is not the newest read/],
   ['not the newest read (a newer run read the snapshot but its sign job failed)',
    { list: [snap_rec.call('20261203T125000Z-fedcba', 'jobs' => [{ 'name' => 'marketplace-live-snapshot', 'status' => 'passed' },
                                                                  { 'name' => 'marketplace-live-sign', 'status' => 'failed' }]),
             snap_rec.call(run_id), other_rec.call('20261203T110000Z-000002')] }, /is not the newest read/],
   ['older than the run list (newest cannot be shown)',
    { list: [other_rec.call('20261203T130000Z-000001'), other_rec.call('20261203T125900Z-000003')] },
    /older than Cairn's run list/],
   ['an empty run list', { list: [] }, /empty or not run ids/],
   ['a malformed run id', { run: '../../etc' }, /is not a Cairn run id/],
   ['an unknown run (404)', { run: '20261203T120000Z-000000' }, /HTTPError: production state unknown/],
   ['a redirect (302) of the run list, which would re-send the token', { redirect_list: true },
    %r{Cairn /api/projects/stigready/runs: HTTPError: production state unknown}],
  ].each do |what, kw, why|
    stub.call(**kw).then do |out, rc|
      describe "a Cairn source that is #{what}" do
        it('is exit 2, never a pass') do
          expect(rc).to eq(2), out
          expect(out).to match(why)
        end
      end
    end
  end
  # A proxy in the environment must not carry the read or the token: urllib honours http_proxy / HTTP_PROXY unless
  # the opener has an empty ProxyHandler, and a proxy could then serve forged evidence under "Fixture inputs: none."
  # The proxy stub logs every request it gets; the read must go direct to the stub Cairn and the log stay empty.
  psrv = File.join(CT_TMP, 'proxy-stub.py')
  plog = File.join(CT_TMP, 'proxy-stub.log')
  File.write(psrv, <<~PY)
    import http.server, sys
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            auth = "yes" if self.headers.get("Authorization") else "no"
            with open(sys.argv[1], "a") as f:
                f.write(self.path + " auth=" + auth + chr(10))
            self.send_response(502); self.end_headers()
        def log_message(self, *a): pass
    s = http.server.HTTPServer(("127.0.0.1", 0), H); print(s.server_port, flush=True); s.serve_forever()
  PY
  File.write(plog, '')
  pio = IO.popen(['python3', '-I', psrv, plog])
  pport = pio.gets.to_i
  raise 'proxy stub did not start' unless pport.positive?
  begin
    proxy = "http://127.0.0.1:#{pport}"
    stub.call(env: { 'http_proxy' => proxy, 'HTTP_PROXY' => proxy, 'no_proxy' => '', 'NO_PROXY' => '' })
  ensure
    Process.kill('TERM', pio.pid)
    pio.close
  end.then do |out, rc|
    seen = File.read(plog)
    describe 'a Cairn source read with http_proxy / HTTP_PROXY set to another server' do
      it('ignores the proxy: the read goes direct, and the proxy gets no request and no token') do
        expect(seen).to eq(''), "the proxy received: #{seen}"
        signed_ok.call(out, rc)
      end
    end
  end
  # A newer snapshot run that failed, or a newer run of another job, is no newer read.
  stub.call(list: [snap_rec.call('20261203T125000Z-fedcba', 'jobs' => [{ 'name' => 'marketplace-live-snapshot',
                                                                         'status' => 'failed' }]),
                   other_rec.call('20261203T124000Z-000004'), snap_rec.call(run_id)]).then do |out, rc|
    describe 'a Cairn source whose only newer snapshot run failed' do
      it('passes the newest-run check (a failed run is no read), and the signed read evidences') do
        signed_ok.call(out, rc)
      end
    end
  end
  CT_DG.call(off, '--cairn-run', run_id, extra: ['--snapshot-signers', CT_SNAP_SIGNERS], env: { 'CAIRN_TOKEN' => '' }).then do |out, rc|
    describe 'a Cairn source with no token' do
      it('is exit 2') do
        expect(rc).to eq(2), out
        expect(out).to match(/needs CAIRN_TOKEN/)
      end
    end
  end
end
