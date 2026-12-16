import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {parseLink, counts, review, readHistory, saveHistory, retention, historyKey} from './review.mjs';
import worker from './worker.mjs';

const sample = 'https://github.com/owner/demo';
assert.deepEqual(parseLink(sample+'.git/'),{repo:'owner/demo',pr:null});
assert.deepEqual(parseLink(sample+'/pull/12/files?x=y#test'),{repo:'owner/demo',pr:12});
for (const url of ['https://other.test/a/b','https://github.com/a/..','a/b/pull/no','a/b/extra','https://github.com@other.test/a/b','a/%2e%2e','a/.git']) {
  assert.throws(()=>parseLink(url));
}
const sha='b'.repeat(40);
let urls=[];
globalThis.fetch=async (url,options)=>{
  urls.push(url);
  assert.equal(options.credentials,'omit');
  assert(!options.headers.Authorization);
  assert(url.startsWith('https://api.github.com/repos/owner/demo/'));
  if(url.endsWith('/pulls/12')) return Response.json({head:{sha}});
  if(url.includes('/commits?')) return Response.json([{sha}]);
  if(url.includes('/check-runs?')) return Response.json({total_count:2,check_runs:[
    {name:'CodeQL',status:'completed',conclusion:'success'},
    {name:'Test',status:'completed',conclusion:'failure'}]});
  return Response.json({total_count:1,statuses:[{context:'build',state:'pending'}]});
};
const report=await review(sample);
assert.equal(urls.length,3);
assert(!urls.some(u=>u.includes('/pulls/')));
assert.deepEqual(counts(report),{passed:1,pending:1,attention:1,security:1,skipped:0});
assert.equal((await review(sample+'/pull/12')).pr,12);
const storage={getItem(k){return this[k]},setItem(k,v){this[k]=v}};
for(let i=1;i<=12;i++) saveHistory(storage,{...report,pr:i});
assert.equal(readHistory(storage).length,10);
assert.equal(readHistory(storage,report.created+retention).length,0);
assert.equal(storage[historyKey],'[]');

const db=new DatabaseSync(':memory:');
db.exec(readFileSync(new URL('./schema.sql',import.meta.url),'utf8'));
const DB={prepare(sql){return{bind(...args){return{first:()=>db.prepare(sql).get(...args)}}}}};
let calls=0;
globalThis.fetch=async (url,opts)=>{
  calls++;
  assert(url.startsWith('https://generativelanguage.googleapis.com/'));
  assert(!opts.body.includes('owner/demo'));
  assert(!opts.body.includes('CodeQL'));
  return Response.json({candidates:[{content:{parts:[{text:'Review pending checks.'}]}}]});
};
async function explain(data,origin='https://example.org') {
  const body=JSON.stringify(data);
  return worker.fetch(new Request('https://example.org/api/public/explain',{
    method:'POST',body,headers:{origin,'content-type':'application/json','content-length':body.length},
  }),{DB,GEMINI_API_KEY:'sample'});
}
const data={...counts(report),partial:false};
assert.equal((await explain(data,'https://invalid.test')).status,403);
assert.equal((await explain({...data,prompt:'test'})).status,400);
assert.equal((await explain({...data,passed:-1})).status,400);
assert.equal((await explain(data)).status,200);
assert.equal((await explain(data)).status,429);
db.exec('UPDATE explanation_budget SET used=12,last_call=0');
assert.equal((await explain(data)).status,429);
assert.equal(calls,1);
console.log('Passed public link handling, commit binding, summary, local history, expiry, privacy and quota checks.');
