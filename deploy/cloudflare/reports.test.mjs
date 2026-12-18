import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {importReport} from './reports.mjs';

const link='https://github.com/example/demo';
const run={
  tool:{driver:{name:'Example',rules:[{id:'example-1',properties:{'security-severity':'8.2'}}]}},
  versionControlProvenance:[{repositoryUri:link+'.git'}],
  results:[{ruleId:'example-1',message:{text:'Example result'},locations:[
    {physicalLocation:{artifactLocation:{uri:'sample.py'},region:{startLine:12}}}]}],
};
const sarif={version:'2.1.0',runs:[run]};
const original=JSON.stringify(sarif);
const report=importReport(sarif,link);
assert.equal(JSON.stringify(sarif),original);
assert.equal(report.bound,true);
assert.deepEqual(report.items[0],{id:'example-1',tool:'Example',severity:'high',
  line:12,message:'Example result',path:'sample.py'});
assert.throws(()=>importReport(sarif,'example/other'),/another repository/);
assert.throws(()=>importReport(sarif,'https://other.invalid/example/demo'));
assert.throws(()=>importReport({runs:[]},link));
assert.throws(()=>importReport([],link));
assert.throws(()=>importReport({version:'2.1.0',runs:[{...run,
  results:Array(5001).fill(run.results[0])}]},link),/5,000/);
const alert={tool:{name:'Example'},rule:{id:'xyz',security_severity_level:'medium'},
  most_recent_instance:{message:{text:'example'},location:{path:'test.js',start_line:5}}};
const alerts=importReport([{...alert,state:'open'},{...alert,state:'dismissed'}],link);
assert.equal(alerts.items.length,1);
assert.equal(alerts.items[0].severity,'medium');
assert.equal(alerts.bound,false);
assert.equal(alerts.items[0].line,5);
const source=readFileSync(new URL('./reports.mjs',import.meta.url),'utf8');
assert.doesNotMatch(source,/innerHTML|fetch\(|localStorage|indexedDB|XMLHttpRequest/);
console.log('Passed SARIF, alert, repository mismatch, size and local-only checks.');
