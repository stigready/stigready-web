# SPDX-FileCopyrightText: 2026 StigReady
# SPDX-License-Identifier: MIT
# Reviews off (Steve, 2026-12-04). This file held decision 0105's review-jobs controls (one Cairn review job per
# review/security, review/marketing and review/qa context, with the Anthropic key). Claude was removed from every system,
# the three jobs are gone from .cairn.yml, and this control keeps them gone.
require 'yaml'

RJOFF_PIPELINE = YAML.safe_load(File.read(File.join(File.expand_path(File.join(File.dirname(__FILE__), '..', '..', '..', '..')), '.cairn.yml')))

control 'reviews-off-01' do
  impact 1.0
  title 'No Cairn job calls a model: no review block and no review/* status in .cairn.yml'
  desc 'Steve, 2026-12-04: Claude and its Anthropic key were removed, so the Cairn review jobs (decision 0105) are gone. A job with a review: block or a review/* status would be a model call or a status nothing posts.'
  jobs = Array(RJOFF_PIPELINE['jobs']).select { |j| j.is_a?(Hash) }
  describe 'jobs with a review: block or a review/* status' do
    subject { jobs.select { |j| j.key?('review') || j['status'].to_s.start_with?('review/') }.map { |j| j['name'] } }
    it { should be_empty }
  end
end
