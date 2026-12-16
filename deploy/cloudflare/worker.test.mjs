import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {timingSafeEqual} from 'node:crypto';
import worker from './worker.mjs';
crypto.subtle.timingSafeEqual=timingSafeEqual;
const db=new DatabaseSync(':memory:');
db.exec(readFileSync(new URL('./schema.sql', import.meta.url),'utf8'));
const DB={prepare(sql){const s=db.prepare(sql);return{bind(...a){return{first:()=>s.get(...a),run:async()=>({meta:s.run(...a)})}}}}};
const env={API_TOKEN:'scan',APPROVAL_TOKEN:'owner',DISPATCH_TOKEN:'github_pat_test',GEMINI_API_KEY:'fake',DB,REPOSITORY:'test/repo',OWNER_ID:'5'};
const head='a'.repeat(40), digest='b'.repeat(64);
let remoteHead=head;
// Mock only GitHub. D1 queries run against a fresh in-memory SQLite database.
globalThis.fetch=async (u,options)=>{
  assert.equal(options.redirect,'manual');
  assert.ok(u.startsWith('https://api.github.com/repos/test/repo/'));
  return Response.json(u.includes('/collaborators/') ?
    {user:{id:5},permission:'admin'} : {state:'open',head:{sha:remoteHead}});
};
const send=async(path,data,token='scan')=>{
 const body=JSON.stringify(data);
 return worker.fetch(new Request('https://example.invalid/api/v1/scans'+path,{method:'POST',headers:{Authorization:'Bearer '+token,'content-length':Buffer.byteLength(body)},body}),env);
};
for (let i=1;i<=3;i++){
 const input={repository:env.REPOSITORY,pr_number:i};
 const {scan_id,trace_id}=await (await send('',input)).json();
 assert.equal((await (await send('',input)).json()).duplicate,true);
 db.prepare("UPDATE scans SET status='running',ticket='test' WHERE id=?").run(scan_id);
 const report={scan_id,trace_id,status:'awaiting_approval',head_sha:head,approval:{scan_id,head_sha:head,status:'pending',artifact_digest:digest}};
 const dest='/'+scan_id+'/result';
 assert.equal((await send(dest,{report},'test')).status,200);
 assert.equal((await send(dest,{report},'test')).status,401);
 const url='/'+scan_id+'/approval',cmd={head_sha:head,action:i===1?'approve':'reject',artifact_digest:digest};
 assert.equal((await send(url,cmd)).status,401);
 assert.equal((await send(url,{...cmd,artifact_digest:'e'.repeat(64)},'owner')).status,409);
 if(i===3)remoteHead='e'.repeat(40);
 assert.equal((await send(url,cmd,'owner')).status,i===3?409:200);
 assert.equal(db.prepare('SELECT status FROM scans WHERE id=?').get(scan_id).status,['','approved','rejected','stale'][i]);
 assert.equal((await send(url,cmd,'owner')).status,409);
}
console.log('Passed duplicate, result replay, access, digest, approve, reject, stale and repeated decision checks');
