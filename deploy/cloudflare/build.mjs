import {mkdir, copyFile, readFile, writeFile} from 'node:fs/promises';
const here = path => new URL(path, import.meta.url);
await mkdir(here('dist/assets/'), {recursive:true});
for (const name of ['app.js','style.css','favicon.svg']) {
  await copyFile(here('../../app/ui/'+name), here('dist/assets/'+name));
}
const html = await readFile(here('../../app/ui/index.html'),'utf8');
await writeFile(here('dist/index.html'),html
  .replace('id="repository"', 'id="repository" readonly')
  .replaceAll('data-hosted hidden', 'data-hosted'));
await writeFile(here('dist/_headers'), `/*
  Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Cache-Control: no-cache
`);
