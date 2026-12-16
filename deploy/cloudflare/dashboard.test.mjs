// Run with Node after build.mjs. No browser credentials or network required.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const read = path => readFileSync(new URL('dist/' + path, import.meta.url), 'utf8');
const html = read('owner/index.html');
assert.match(html, /href="\/assets\/favicon.svg"/);
assert.match(read('assets/favicon.svg'), /<svg /);
assert.match(html, /id="repository" readonly/);
assert.match(html, /<select id="pr-number"/);
assert.doesNotMatch(read('index.html'), /id="(?:token|pr-number|scan-id)"/);
assert.match(read('index.html'), /id="link"/);
assert.match(read('index.html'), /href="\/owner\/">Open Copilot/);
assert.equal(read('index.html').match(/data-step=/g).length, 5);
assert.match(html, /id="publication" hidden/);
assert(!html.includes('data-hosted hidden'));

const ids = [...html.matchAll(/\sid="([\w-]+)"/g)].map(m => m[1]);
assert.equal(ids.length, new Set(ids).size);
for (const [,id] of html.matchAll(/(?:for="|href="#|aria-describedby="|aria-labelledby=")([^"]+)"/g)) {
  assert(ids.includes(id), id);
}

function element() {
  return {
    value:'', classList:{toggle() {}}, children:[],
    replaceChildren() { this.children=[]; },
    append(...items) { this.children.push(...items); },
    addEventListener(event, listener) { this[event]=listener; },
    focus() {}, select() { this.selected=true; },
  };
}
const nodes = Object.fromEntries(ids.map(id => [id, element()]));
nodes['recent-button'].parentElement = {hidden:false};
const job = {
  scan_id:'00000000-0000-4000-8000-000000000111',
  request:{pr_number:1, repository:'test/repo'}, status:'partial',
  report:{findings:[], excluded_files:['README.md'], changed_files:[], results:[]},
};
const document = {createElement:element, getElementById:id => nodes[id]};
let copied;
const navigator = {clipboard:{writeText:async id => { copied=id; }}};
const fetch = async path => ({
  ok:true, json:async () => path.endsWith('/scans')
    ? [{id:job.scan_id, pr:1, created:1, status:'partial'}] : job,
});
runInNewContext(read('assets/app.js'), {document, navigator, fetch, setTimeout, clearTimeout});
nodes.token.value='example';
await nodes['recent-button'].click();
await nodes.recent.children[0].click();
assert(nodes.empty.hidden);
assert.equal(nodes.report.hidden, false);
assert.equal(nodes['scan-id'].value, job.scan_id);
assert(nodes.publication.hidden);
// Copy must refer to the displayed report even while a different ID is being typed.
nodes['scan-id'].value='other';
await nodes['copy-id'].click();
assert.equal(copied, job.scan_id);
navigator.clipboard=undefined;
await nodes['copy-id'].click();
assert(nodes['scan-id'].selected);
assert.equal(nodes['scan-id'].value, job.scan_id);
console.log('Passed guide links, favicon, recent reports, copy ID and clipboard fallback checks.');
