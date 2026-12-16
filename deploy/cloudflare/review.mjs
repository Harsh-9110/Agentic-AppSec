// Public GitHub requests have no credentials and never pass through the private scan API.
const shaPattern = /^[a-f0-9]{40}$/;
export const retention = 24 * 60 * 60 * 1000;
export const historyKey = 'appsec.reports.v1';
export const example = 'https://github.com/Harsh-9110/Agentic-AppSec';

export function parseLink(value) {
  const input = value.trim();
  const match = /^(?:https:\/\/(?:www\.)?github\.com\/|github\.com\/)?([a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?)\/([a-z0-9_.-]{1,100})(?:\/pull\/([1-9][0-9]{0,9})(?:\/(?:files|commits|checks))?)?\/?(?:[?#].*)?$/i.exec(input);
  const name = match?.[2].replace(/\.git$/i, '');
  if (!name || /^\.+$/.test(name) || /^(?:www\.)?github\.com$/i.test(match[1]))
    throw new Error('Paste a public link like https://github.com/owner/project or a GitHub pull request link.');
  return {repo:match[1]+'/'+name, pr:match[3] ? Number(match[3]) : null};
}

async function github(repo, path, signal) {
  const res = await fetch('https://api.github.com/repos/'+repo+path, {
    headers:{Accept:'application/vnd.github+json'}, credentials:'omit', redirect:'error',
    referrerPolicy:'no-referrer', cache:'no-store', signal,
  });
  if (res.status===429 || res.status===403) throw new Error('GitHub limited public requests. Please try again later.');
  if (res.status===404) throw new Error('GitHub could not find a public project or pull request at this link. Check the spelling and visibility.');
  if (res.status===409) throw new Error('This repository needs a commit before it can be reviewed.');
  if (!res.ok) throw new Error('GitHub could not load the project. Please try again.');
  return res.json();
}

const bucket = state => {
  if (state==='success') return 'passed';
  if (['pending','queued','in_progress','waiting','requested','expected'].includes(state)) return 'pending';
  if (['skipped','neutral'].includes(state)) return 'skipped';
  return 'attention';
};
function check(name, state) {
  const label = String(name || 'Unnamed check').slice(0,120);
  return {label, state:String(state || 'unknown').replaceAll('_',' ').slice(0,30), group:bucket(state),
    security:/\b(codeql|sast|security|semgrep|bandit|trivy|snyk|dependabot|gitleaks|appsec|osv|grype|sonarcloud)\b/i.test(label)};
}
export function counts(report) {
  const totals = {passed:0, pending:0, attention:0, skipped:0, security:0};
  for (const item of report.items) {
    totals[item.group]++;
    if (item.security) totals.security++;
  }
  return totals;
}
export async function review(value, signal) {
  const {repo,pr}=parseLink(value);
  const data = await github(repo,pr ? '/pulls/'+pr : '/commits?per_page=1',signal);
  const sha = pr ? data.head?.sha : data[0]?.sha;
  if (!shaPattern.test(sha)) throw new Error('There is no commit to review at this link yet.');
  const base = '/commits/'+sha;
  const [checks, statuses] = await Promise.allSettled([
    github(repo,base+'/check-runs?per_page=100&filter=latest',signal),
    github(repo,base+'/status?per_page=100',signal),
  ]);
  if (checks.status==='rejected' && statuses.status==='rejected') throw checks.reason;
  const runs=checks.value?.check_runs || [], states=statuses.value?.statuses || [];
  const items = [
    ...runs.map(c=>check(c.name, c.status==='completed' ? c.conclusion : c.status)),
    ...states.map(c=>check(c.context,c.state)),
  ];
  const partial = !checks.value || !statuses.value ||
    checks.value.total_count>runs.length || statuses.value.total_count>states.length;
  return {repo,pr,sha,items,partial,created:Date.now()};
}

export function readHistory(storage, now=Date.now()) {
  const saved = JSON.parse(storage.getItem(historyKey) || '[]');
  const recent = saved.filter(r=>{
    try {
      return r.created<=now && now-r.created<retention && shaPattern.test(r.sha) &&
        Array.isArray(r.items) && r.items.length<=200 && parseLink(r.repo).repo===r.repo &&
        (r.pr===null || Number.isSafeInteger(r.pr));
    } catch { return false; }
  }).slice(0,10);
  if (recent.length!==saved.length) storage.setItem(historyKey,JSON.stringify(recent));
  return recent;
}
export function saveHistory(storage, report) {
  const recent=readHistory(storage).filter(r=>r.repo!==report.repo || r.sha!==report.sha || r.pr!==report.pr);
  const next=[report,...recent].slice(0,10);
  storage.setItem(historyKey,JSON.stringify(next));
  return next;
}
