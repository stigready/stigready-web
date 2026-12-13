# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: MIT
# Nested-anchor guard (stigready-web#135 regression): the StigForge hero card in index.html is itself an <a>, and #135
# put a second <a> inside its description. HTML forbids an <a> inside an <a>: the browser closes the outer link early,
# moves the description out of the card and draws a broken, overlapping card. Every tracked .html file is read as
# written, with Python's html.parser (which reports tags as authored rather than applying the browser's repair), and
# an <a> start tag seen while another <a> is still open is a finding. Tags inside comments, <script> and <style> are
# not markup and are ignored.
require 'open3'
require 'tmpdir'
require 'json'

NA_ROOT = File.expand_path(File.join(File.dirname(__FILE__), '..', '..', '..', '..'))
NA_CHECKER = <<~'PY'
  import json, subprocess, sys
  from html.parser import HTMLParser
  from pathlib import Path

  class NestedAnchors(HTMLParser):
      def __init__(self):
          super().__init__(convert_charrefs=True)
          self.open_a = 0
          self.findings = []
      def handle_starttag(self, tag, attrs):
          if tag == 'a':
              if self.open_a:
                  self.findings.append(self.getpos()[0])
              self.open_a += 1
      def handle_startendtag(self, tag, attrs):
          # <a/> is not self-closing in HTML; treat it as a start tag.
          self.handle_starttag(tag, attrs)
      def handle_endtag(self, tag):
          if tag == 'a' and self.open_a:
              self.open_a -= 1

  def scan(path):
      p = NestedAnchors()
      p.feed(Path(path).read_text(encoding='utf-8', errors='replace'))
      p.close()
      return p.findings

  root = Path(sys.argv[1])
  if len(sys.argv) > 2:  # explicit files (the negative case)
      pages = sys.argv[2:]
  else:
      out = subprocess.run(['git', 'ls-files', '-z', '--', '*.html'], cwd=root, capture_output=True, check=True).stdout
      pages = sorted(x for x in out.decode().split('\0') if x)
  findings = [f'{rel}:{line}: <a> nested inside another <a>' for rel in pages for line in scan(root / rel)]
  print(json.dumps({'pages': len(pages), 'findings': findings}))
  sys.exit(1 if findings else 0)
PY

na_run = lambda do |root, *files|
  out, st = Open3.capture2e('python3', '-c', NA_CHECKER, root, *files)
  [JSON.parse(out.lines.last), st.exitstatus, out]
rescue JSON::ParserError
  [{ 'pages' => 0, 'findings' => ["checker did not run: #{out}"] }, 2, out]
end

NA_RESULT, NA_RC, NA_OUT = na_run.call(NA_ROOT)

NA_NEG_RESULT = Dir.mktmpdir('nested-anchors') do |dir|
  File.write(File.join(dir, 'bad.html'), <<~HTML)
    <html><body>
    <!-- <a href="/c"><a href="/d">commented out, not markup</a></a> -->
    <a href="#card"><div>card <a href="/inner">nested</a></div></a>
    </body></html>
  HTML
  File.write(File.join(dir, 'good.html'), <<~HTML)
    <html><body><a href="#card"><div>card <span>fine</span></div></a> <a href="/next">next</a>
    <script>var s = '<a href="/x"><a href="/y">in a script string</a></a>';<\/script></body></html>
  HTML
  bad, bad_rc = na_run.call(dir, 'bad.html')
  good, good_rc = na_run.call(dir, 'good.html')
  { 'bad' => bad, 'bad_rc' => bad_rc, 'good' => good, 'good_rc' => good_rc }
end

control 'web-no-nested-anchors' do
  impact 1.0
  title 'No published page has an <a> element nested inside another <a> element (stigready-web#135 overlap regression)'
  desc 'nested-anchor checker output:', NA_OUT
  describe 'pages scanned' do
    subject { NA_RESULT['pages'] }
    it { should be > 0 }
  end
  describe 'nested <a> findings' do
    subject { NA_RESULT['findings'] }
    it { should eq [] }
  end
  describe 'checker exit status' do
    subject { NA_RC }
    it { should eq 0 }
  end
  describe 'negative case: a nested <a> snippet is rejected' do
    subject { [NA_NEG_RESULT['bad_rc'], NA_NEG_RESULT['bad']['findings'].length] }
    it { should eq [1, 1] }
  end
  describe 'negative case: sibling anchors and anchors in comments/scripts are accepted' do
    subject { [NA_NEG_RESULT['good_rc'], NA_NEG_RESULT['good']['findings']] }
    it { should eq [0, []] }
  end
end
