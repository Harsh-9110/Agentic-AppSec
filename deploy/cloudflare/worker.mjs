const ROOT = '/api/v1/scans';
const enc = new TextEncoder();
const uuid = () => crypto.randomUUID();
const json = (value, status = 200) => Response.json(value, {
  status, headers: {'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff'},
});
function need(ok, status, detail) {
  if (!ok) throw json({detail}, status);
}
function equal(a,b) {
  if (!a || !b || typeof a !== 'string' || typeof b !== 'string') return false;
  const x = enc.encode(a), y = enc.encode(b);
  return x.length === y.length && crypto.subtle.timingSafeEqual(x,y);
}
async function body(req, limit=2048) {
  const size = Number(req.headers.get('content-length'));
  need(size > 0 && size <= limit, 413, 'Invalid request size.');
  try { return await req.json(); } catch { throw json({detail:'Invalid JSON.'},400); }
}
async function github(env, route, payload) {
  // Manual mode lets Workers reject redirects without forwarding credentials.
  const response = await fetch('https://api.github.com/repos/'+env.REPOSITORY+route,{
    method: payload ? 'POST' : 'GET',
    redirect:'manual',
    headers:{Authorization:'Bearer '+env.DISPATCH_TOKEN, 'User-Agent':'Agentic-AppSec',
      Accept:'application/vnd.github+json','Content-Type':'application/json'},
    body: payload ? JSON.stringify(payload) : undefined,
  }).catch(()=>{throw json({detail:'GitHub could not be reached.'},502);});
  need(response.ok, response.status===404 && !payload ? 404 : 502,
    payload ? 'GitHub could not start the workflow. Check the Actions permission and workflow.' :
      'GitHub could not verify the pull request or permissions.');
  return payload ? null : response.json().catch(()=>{throw json({detail:'GitHub response was invalid.'},502);});
}
const decode = s => Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')), c=>c.charCodeAt(0));
const parse = s => JSON.parse(new TextDecoder().decode(decode(s)));

// A public workflow input cannot by itself authenticate a runner.
async function verifyRunner(jwt, env, id) {
  const issuer='https://token.actions.githubusercontent.com';
  try {
    const parts=jwt.split('.');
    if(parts.length!==3 || jwt.length>12000) return null;
    const [header,payload,sig]=parts, h=parse(header), c=parse(payload);
    const now=Date.now()/1000;
    if(h.alg!=='RS256' || c.iss!==issuer || c.aud!=='appsec:'+id ||
       c.repository_id!==env.REPOSITORY_ID || c.repository_owner_id!==env.OWNER_ID ||
       c.repository!==env.REPOSITORY || c.ref!=='refs/heads/main' ||
       c.workflow_ref!==env.REPOSITORY+'/.github/workflows/cloudflare-scan.yml@refs/heads/main' ||
       c.event_name!=='workflow_dispatch' || c.runner_environment!=='github-hosted' ||
       !Number.isFinite(c.exp) || c.exp<=now || !(c.nbf<=now+30) || !/^\d+$/.test(c.run_id)) return null;
    const keyResponse=await fetch(issuer+'/.well-known/jwks',{redirect:'manual'});
    if (!keyResponse.ok) return null;
    const keys=await keyResponse.json();
    const key=keys.keys.find(k=>k.kid===h.kid && k.kty==='RSA');
    const algo={name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'};
    const pub=await crypto.subtle.importKey('jwk',key,algo,false,['verify']);
    const valid=await crypto.subtle.verify(algo,pub,decode(sig),enc.encode(header+'.'+payload));
    return valid ? String(c.run_id) : null;
  } catch { return null; }
}
function job(row,env) {
  return {scan_id:row.id,trace_id:row.trace,status:row.status,
    request:{repository:env.REPOSITORY,pr_number:row.pr,head_sha:row.head},
    created_at:new Date(row.created).toISOString(),updated_at:new Date(row.updated).toISOString(),
    error:row.error,report:row.report ? JSON.parse(row.report) : null};
}
async function enqueue(req,env) {
  const input=await body(req);
  const pr=input?.pr_number;
  need(input?.repository?.toLowerCase?.()===env.REPOSITORY.toLowerCase() &&
    Number.isSafeInteger(pr) && pr>0,400,'Choose '+env.REPOSITORY+' and a valid PR number.');
  const info=await github(env,'/pulls/'+pr);
  const head=info.head?.sha;
  need(/^[0-9a-f]{40}$/.test(head) && (!input.head_sha || head===input.head_sha),409,'PR head changed.');
  const now=Date.now(), id=uuid(), trace=uuid();
  await env.DB.prepare("UPDATE scans SET status='failed', error='Scan timed out. Please retry.', ticket=NULL, updated=? WHERE status IN ('queued','running') AND created<?").bind(now,now-2700000).run()
    .catch(()=>{throw json({detail:'Could not expire old scans.'},503);});
  const added=await env.DB.prepare(`INSERT OR IGNORE INTO scans(id,trace,pr,head,status,created,updated)
    VALUES(?,?,?,?,'queued',?,?)`).bind(id,trace,pr,head,now,now).run()
    .catch(()=>{throw json({detail:'Could not save the scan.'},503);});
  if(!added.meta.changes) {
    const old=await env.DB.prepare("SELECT id,trace,status FROM scans WHERE pr=? AND head=? AND status IN ('queued','running','awaiting_approval')").bind(pr,head).first();
    need(old,409,'Scan changed. Please try again.');
    return json({scan_id:old.id,trace_id:old.trace,status:old.status,duplicate:true},202);
  }
  try {
    await github(env,'/actions/workflows/cloudflare-scan.yml/dispatches',{ref:'main', inputs:{scan_id:id}});
  } catch (error) {
    await env.DB.prepare("UPDATE scans SET status='failed',error='Dispatch failed' WHERE id=? AND status='queued'").bind(id).run();
    throw error;
  }
  return json({scan_id:id,trace_id:trace,status:'queued',duplicate:false},202);
}
async function decide(req,env,row) {
  const cmd=await body(req);
  const report=JSON.parse(row.report), approval=report?.approval;
  need(row.status==='awaiting_approval' && approval?.status==='pending' &&
    ['approve','reject'].includes(cmd?.action) && cmd.head_sha===row.head &&
    approval.head_sha===row.head && approval.scan_id===row.id &&
    approval.artifact_digest===cmd.artifact_digest && /^[a-f0-9]{64}$/.test(cmd.artifact_digest),
    409,'Decision does not match a pending patch.');
  const owner=env.REPOSITORY.split('/')[0];
  const permission=await github(env,'/collaborators/'+owner+'/permission');
  need(String(permission.user?.id)===env.OWNER_ID && ['admin','maintain','write'].includes(permission.permission),
    403,'Approver no longer has write access.');
  const info=await github(env,'/pulls/'+row.pr);
  const stale=info.state!=='open' || info.head.sha!==row.head;
  const status=stale?'stale':cmd.action==='approve'?'approved':'rejected';
  const now=Date.now();
  if(!stale) Object.assign(approval,{action:cmd.action,actor:owner,event_id:uuid()});
  Object.assign(approval,{status,updated_at:new Date(now).toISOString(),resume_pending:false});
  report.status=status;
  const saved=await env.DB.prepare("UPDATE scans SET status=?,report=?,updated=? WHERE id=? AND status='awaiting_approval'")
    .bind(status,JSON.stringify(report),now,row.id).run();
  need(saved.meta.changes,409,'A decision already exists.');
  need(!stale,409,'Pull request closed or changed. Run a new scan.');
  return json(approval);
}

// The public page can ask about bounded numeric totals only. It cannot use
// the private scan API, inspect job records, or supply a prompt or model.
async function explain(req,env) {
  need(req.headers.get('Origin')===new URL(req.url).origin &&
    req.headers.get('Content-Type')?.split(';')[0]==='application/json',403,'Use the dashboard.');
  const data=await body(req,200);
  const fields=['passed','attention','pending','skipped','security'];
  need(data && Object.keys(data).length===6 && typeof data.partial==='boolean' &&
    fields.every(k=>Number.isInteger(data[k]) && data[k]>=0 && data[k]<=200),400,'Invalid totals.');
  const total=data.passed+data.attention+data.pending+data.skipped;
  need(total<=200 && data.security<=total,400,'Invalid totals.');
  need(env.GEMINI_API_KEY,503,'Explanation unavailable.');
  const now=Date.now(), day=Math.floor(now/86400000);
  const slot=await env.DB.prepare(`INSERT INTO explanation_budget(id,day,used,last_call)
    VALUES(1,?,1,?) ON CONFLICT(id) DO UPDATE SET
    day=excluded.day,used=CASE WHEN day=excluded.day THEN used+1 ELSE 1 END,
    last_call=excluded.last_call WHERE last_call<=? AND (day<>excluded.day OR used<12)
    RETURNING used`).bind(day,now,now-60000).first();
  need(slot,429,'Free explanation limit reached.');
  const prompt='In plain English explain these GitHub check totals to a beginner. Use at most three short sentences, no Markdown. Suggest one next step. Mention if no checks have security-related names. The checks were previously published. Make no claims about stability or safety. Never say no action is needed, guess a failure cause or invent tools. '+
    'Passed '+data.passed+', failed or interrupted '+data.attention+', pending '+data.pending+
    ', skipped or neutral '+data.skipped+', checks with security-related names '+data.security+
    ', incomplete data '+data.partial+'.';
  const res=await fetch('https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent',{
    method:'POST',redirect:'manual',headers:{'Content-Type':'application/json','x-goog-api-key':env.GEMINI_API_KEY},
    body:JSON.stringify({contents:[{parts:[{text:prompt}]}],generationConfig:{maxOutputTokens:512}}),
    signal:AbortSignal.timeout(25000),
  });
  need(res.ok,503,'Explanation unavailable.');
  const parts=(await res.json()).candidates?.[0]?.content?.parts;
  const explanation=parts?.filter(p=>!p.thought).map(p=>p.text).join(' ').trim();
  need(explanation,503,'Explanation unavailable.');
  return json({explanation:explanation.slice(0,1200)});
}

async function route(req,env) {
  const path=new URL(req.url).pathname, method=req.method;
  if(path==='/api/public/explain' && method==='POST') return explain(req,env);
  const ready=Boolean(env.API_TOKEN && env.APPROVAL_TOKEN && env.DISPATCH_TOKEN && env.GEMINI_API_KEY);
  if(path==='/healthz') {
    await env.DB.prepare('SELECT id FROM scans LIMIT 1').first();
    return json({status:ready?'ok':'setup'},ready?200:503);
  }
  if(path==='/docs') return json({repository:env.REPOSITORY,authentication:'Bearer token',
    endpoints:['POST /api/v1/scans with repository and pr_number','GET /api/v1/scans',
      'GET /api/v1/scans/{id}','POST /api/v1/scans/{id}/approval with separate approval token, action, artifact_digest and head_sha']});
  need(ready,503,'Service configuration is incomplete.');
  const token=/^Bearer (\S+)$/.exec(req.headers.get('Authorization')||'')?.[1];
  const match=/^\/api\/v1\/scans\/([a-f0-9-]{36})(?:\/(claim|result|approval))?$/.exec(path);
  const [,id,op]=match||[];
  if(op==='claim' && method==='POST') {
    const run=await verifyRunner(token,env,id);
    need(run,401,'Runner identity required.');
    const ticket=uuid()+uuid(), now=Date.now();
    const row=await env.DB.prepare(`UPDATE scans SET run=?,ticket=?,status='running',updated=?
      WHERE id=? AND status='queued' AND created>? RETURNING *`).bind(run,ticket,now,id,now-2700000).first();
    need(row,409,'Job already claimed or expired.');
    return json({job:job(row,env),ticket,gemini:env.GEMINI_API_KEY});
  }
  if(op==='result' && method==='POST') {
    const row=await env.DB.prepare("SELECT * FROM scans WHERE id=? AND status='running'").bind(id).first();
    need(row && equal(token,row.ticket),401,'Invalid job ticket.');
    const {report,error}=await body(req,1800000);
    need((!report && error==='failed') || (report && report.scan_id===id && report.trace_id===row.trace &&
      report.head_sha===row.head && ['completed','failed','partial','stale','awaiting_approval'].includes(report.status)),
      400,'Result does not match job.');
    const saved=await env.DB.prepare(`UPDATE scans SET report=?,error=?,status=?,updated=?,ticket=NULL
      WHERE id=? AND status='running' AND ticket=?`).bind(report?JSON.stringify(report):null,
      report?null:'The scan failed. Check the GitHub Actions run.',report?.status||'failed',Date.now(),id,token).run();
    need(saved.meta.changes,409,'Result already submitted.');
    return json({ok:true});
  }
  const decision=op==='approval' && method==='POST';
  need(equal(token,decision?env.APPROVAL_TOKEN:env.API_TOKEN),401,'Invalid access token.');
  if(path==='/api/v1/pulls' && method==='GET') {
    const pulls=await github(env,'/pulls?state=all&sort=created&direction=desc&per_page=30');
    return json(pulls.map(({number,title,state})=>({number,title,state})));
  }
  if(path===ROOT && method==='POST') return enqueue(req,env);
  if(path===ROOT && method==='GET') {
    const rows=await env.DB.prepare("SELECT id,pr,status,created FROM scans ORDER BY created DESC LIMIT 10").all();
    return json(rows.results);
  }
  need(id && (method==='GET' && !op || decision),404,'Unknown endpoint.');
  let row=await env.DB.prepare("SELECT * FROM scans WHERE id=?").bind(id).first();
  need(row,404,'Scan not found.');
  if(decision) return decide(req,env,row);
  if(['queued','running'].includes(row.status) && Date.now()-row.created>2700000) {
    await env.DB.prepare("UPDATE scans SET status='failed',error='Scan timed out. Please retry.',ticket=NULL,updated=? WHERE id=? AND status IN ('queued','running')").bind(Date.now(),id).run();
    row=await env.DB.prepare('SELECT * FROM scans WHERE id=?').bind(id).first();
  }
  return json(job(row,env));
}
export default {
  async fetch(req,env) {
    try { return await route(req,env); }
    catch(e) {
      if(e instanceof Response) return e;
      const category = e?.message?.includes('D1_') ? 'database' :
        e instanceof TypeError ? 'request' : e instanceof ReferenceError ? 'configuration' : 'internal';
      return json({detail:'Service unavailable. Try again shortly.', category},503);
    }
  },
};
