(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  let currentId = '';
  let pollTimer = null;
  const terminal = new Set(['completed', 'partial', 'failed', 'approved', 'rejected', 'stale', 'awaiting_approval']);
  let revision = 0;
  const hosted = !$('recent-button').parentElement.hidden;

  function notice(message, error = false) {
    $('notice').textContent = message;
    $('notice').classList.toggle('error', error);
  }
  function setStatus(value) {
    $('status').textContent = value.replaceAll('_', ' ');
    $('status').className = 'status ' + value;
  }
  function auth(token) { return { Authorization: `Bearer ${token.trim()}` }; }
  async function request(path, options = {}, token = $('token').value) {
    if (!token.trim()) throw new Error('Enter your API token first.');
    const response = await fetch(path, {
      ...options,
      headers: { ...auth(token), ...(options.headers || {}) },
      cache: 'no-store',
    });
    let data;
    try { data = await response.json(); } catch { throw new Error(`Server returned HTTP ${response.status}.`); }
    if (!response.ok) {
      const detail = typeof data.detail === 'string' ? data.detail : `HTTP ${response.status}`;
      throw new Error(detail);
    }
    return data;
  }
  function addChip(parent, text, className = '') {
    const chip = document.createElement('span');
    chip.className = 'chip ' + className;
    chip.textContent = text;
    parent.append(chip);
  }
  function stageText(stage, label) {
    if (!stage) return `${label} is disabled or has not started.`;
    const count = Array.isArray(stage.outcomes) ? stage.outcomes.length : 0;
    return `${stage.status || 'available'} · ${count} outcome${count === 1 ? '' : 's'}`;
  }
  function render(job) {
    $('empty').hidden = true;
    $('report').hidden = false;
    setStatus(job.status);
    const report = job.report;
    const repo = job.request.repository;
    const pr = job.request.pr_number;
    $('report-title').textContent = `${repo} #${pr}`;
    $('pr-link').href = `https://github.com/${encodeURI(repo)}/pull/${pr}`;
    $('report-meta').textContent = `Scan ID · ${job.scan_id}${report?.head_sha ? ' · Commit ' + report.head_sha.slice(0, 12) : ''}`;
    $('finding-count').textContent = String(report?.findings?.length || 0);
    const excluded = report?.excluded_files || [];
    $('file-count').textContent = String((report?.changed_files?.length || 0) + excluded.length);
    $('scanner-count').textContent = `${(report?.results || []).filter((x) => x.status === 'completed').length}/3`;
    $('scanners').replaceChildren();
    for (const scanner of report?.results || []) addChip($('scanners'), `${scanner.scanner}: ${scanner.status}`, scanner.status);
    if (!report?.results?.length) addChip($('scanners'), job.error || 'Waiting for scanners');
    $('findings').replaceChildren();
    if (excluded.length) {
      const note = document.createElement('p');
      note.className = 'muted';
      note.textContent = `Skipped ${excluded.length} file${excluded.length === 1 ? '' : 's'} · ${excluded.slice(0, 5).join(', ')}${excluded.length > 5 ? '…' : ''}`;
      $('findings').append(note);
    }
    const triageById = new Map((report?.triage?.outcomes || []).map((item) => [item.finding_id, item]));
    const fixById = new Map((report?.fixes?.outcomes || []).map((item) => [item.finding_id, item]));
    const reviewById = new Map((report?.review?.outcomes || []).map((item) => [item.finding_id, item]));
    for (const finding of report?.findings || []) {
      const card = document.createElement('article');
      card.className = 'finding';
      const top = document.createElement('div');
      top.className = 'finding-top';
      const severity = document.createElement('span');
      severity.className = 'severity ' + finding.severity;
      severity.textContent = finding.severity.toUpperCase();
      const title = document.createElement('strong');
      title.textContent = finding.rule_id;
      top.append(severity, title);
      const location = document.createElement('code');
      location.textContent = `${finding.file}:${finding.line} · ${finding.scanner}`;
      const message = document.createElement('p');
      message.textContent = finding.message;
      card.append(top, location, message);
      const triage = triageById.get(finding.id);
      const fix = fixById.get(finding.id);
      const review = reviewById.get(finding.id);
      if (triage) {
        const summary = document.createElement('p');
        summary.textContent = `AI triage: ${triage.decision?.verdict || triage.status}${triage.suppressed ? ' · suppressed' : ''}${triage.decision?.reasoning ? ' · ' + triage.decision.reasoning : ''}`;
        card.append(summary);
      }
      if (fix) {
        const summary = document.createElement('p');
        summary.textContent = `Patch: ${fix.status}${review ? ' · independent review: ' + review.status : ''}`;
        card.append(summary);
        const verification = fix.attempts?.at(-1)?.verification;
        if (verification) {
          const evidence = document.createElement('p');
          evidence.textContent = `Docker · original ${verification.baseline?.status || 'unavailable'} · patched ${verification.candidate?.status || 'unavailable'} · rescan ${verification.rescan?.status || 'unavailable'}`;
          card.append(evidence);
        }
        if (review?.decision?.evidence_ids?.length || review?.reason_codes?.length) {
          const rationale = document.createElement('p');
          rationale.textContent = review.reason_codes?.length
            ? 'Review stopped · ' + review.reason_codes.map(value => value.replaceAll('_',' ')).join(', ')
            : 'Review references · ' + review.decision.evidence_ids.join(', ');
          card.append(rationale);
        }
        const patch = fix.attempts?.at(-1)?.patch;
        if (patch?.diff) {
          const details = document.createElement('details');
          const label = document.createElement('summary');
          label.textContent = 'View proposed diff';
          const diff = document.createElement('pre');
          diff.textContent = patch.diff;
          details.append(label, diff);
          card.append(details);
        }
      }
      $('findings').append(card);
    }
    if (!report?.findings?.length) {
      const message = document.createElement('p');
      message.className = 'muted';
      message.textContent = report ? 'No findings reported. Check scanner status above before treating this as a clean scan.' : job.error || 'Waiting for results.';
      if (report && !report.changed_files?.length && excluded.length) {
        message.textContent = 'No supported files to scan. Choose a pull request that changes source code.';
      }
      $('findings').append(message);
    }
    $('triage-state').textContent = stageText(report?.triage, 'AI triage');
    $('fix-state').textContent = stageText(report?.fixes, 'Patch generation');
    $('review-state').textContent = stageText(report?.review, 'Review');
    const approval = report?.approval;
    $('approval').hidden = !(approval && approval.status === 'pending');
    $('publication').hidden = !(hosted && job.status === 'approved' && approval?.status === 'approved');
    $('publish-digest').textContent = $('publication').hidden ? '' : approval.artifact_digest;
    $('approval-digest').textContent = approval ? `Artifact digest: ${approval.artifact_digest}` : '';
    $('raw-report').textContent = JSON.stringify(job, null, 2);
  }
  async function load(id, polling = false) {
    const target = id.trim();
    if (!target) throw new Error('Enter a scan ID.');
    const version = ++revision;
    clearTimeout(pollTimer);
    const job = await request(`/api/v1/scans/${encodeURIComponent(target)}`);
    if (version !== revision) return;
    if (!polling) {
      $('approval-token').value = '';
      $('copy-status').textContent = '';
      $('scan-id').value = job.scan_id;
    }
    currentId = target;
    render(job);
    if (job.error) notice(job.error, true);
    else if (terminal.has(job.status)) notice('Report loaded.');
    else if (hosted) notice(job.status === 'queued' ? 'Preparing the GitHub runner. This can take a few minutes.' : 'Scan running. Results update automatically.');
    if (!terminal.has(job.status)) pollTimer = setTimeout(() => load(currentId, true).catch((error) => notice(error.message, true)), 8000);
  }
  $('copy-id').addEventListener('click', async () => {
    const id = currentId;
    if (!id) return;
    try {
      await navigator.clipboard.writeText(id);
      if (id === currentId) $('copy-status').textContent = 'Copied';
    } catch {
      if (id !== currentId) return;
      $('scan-id').value = id;
      $('scan-id').focus();
      $('scan-id').select();
      notice('Scan ID selected. Use your device’s Copy command.');
    }
  });
  if (hosted) $('recent-button').addEventListener('click', async () => {
    const recent = $('recent');
    recent.replaceChildren();
    try {
      const rows = await request('/api/v1/scans');
      recent.replaceChildren();
      if (rows.length) notice('Choose a scan to open its report.');
      if (!rows.length) notice('No scans yet.');
      for (const row of rows) {
        const button = document.createElement('button');
        button.type = 'button';
        button.textContent = `PR #${row.pr} · ${row.status.replaceAll('_', ' ')} · ${new Date(row.created).toLocaleString()}`;
        button.addEventListener('click', () => load(row.id).catch(error => notice(error.message, true)));
        recent.append(button);
      }
    } catch (error) { notice(error.message, true); }
  });
  const picker = $('pr-number');
  let pullRequest;
  if (hosted) {
    $('token').addEventListener('input', () => {
      pullRequest = null;
      picker.replaceChildren(new Option('Latest pull request', ''));
    });
    $('token').addEventListener('change', () => {
      if ($('token').value.trim()) loadPulls().catch(error => notice(error.message, true));
    });
  }
  function loadPulls() {
    if (pullRequest) return pullRequest;
    const pending = request('/api/v1/pulls').then(rows => {
      if (pending !== pullRequest) return;
      if (!rows.length) throw new Error('This repository has no pull requests yet.');
      picker.replaceChildren(...rows.map(row =>
        new Option(`#${row.number} · ${row.title} (${row.state})`, String(row.number))));
      notice('Latest pull request selected. Check the title before starting.');
    }).catch(error => {
      if (pending === pullRequest) { pullRequest = null; throw error; }
    });
    pullRequest = pending;
    return pending;
  }
  $('scan-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    $('scan-button').disabled = true;
    notice('Queueing scan…');
    try {
      const repository = $('repository').value.trim();
      if (hosted) await loadPulls();
      const pr_number = Number($('pr-number').value);
      if (!pr_number) throw new Error('Choose a pull request.');
      const accepted = await request('/api/v1/scans', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ repository, pr_number }),
      });
      notice(accepted.duplicate ? 'Existing scan loaded.' : 'Scan queued. Results update automatically.');
      await load(accepted.scan_id);
    } catch (error) { notice(error.message, true); }
    finally { $('scan-button').disabled = false; }
  });
  $('load-button').addEventListener('click', () => load($('scan-id').value).catch((error) => notice(error.message, true)));
  async function decide(action) {
    const report = JSON.parse($('raw-report').textContent).report;
    const digest = report?.approval?.artifact_digest;
    const head = report?.head_sha;
    const token = $('approval-token').value;
    if (!token.trim()) { notice('Enter your separate approval token.', true); return; }
    try {
      await request(`/api/v1/scans/${encodeURIComponent(currentId)}/approval`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, artifact_digest: digest, head_sha: head }),
      }, token);
      $('approval-token').value = '';
      notice(`${action === 'approve' ? 'Approval' : 'Rejection'} recorded.`);
      await load(currentId);
    } catch (error) { notice(error.message, true); }
  }
  $('approve-button').addEventListener('click', () => decide('approve'));
  $('reject-button').addEventListener('click', () => decide('reject'));
})();
