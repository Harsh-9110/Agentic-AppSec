import {mkdir, copyFile, readFile, writeFile} from 'node:fs/promises';
const here = path => new URL(path, import.meta.url);
await mkdir(here('dist/assets/'), {recursive:true});
await mkdir(here('dist/owner/'), {recursive:true});
await mkdir(here('dist/reports/'), {recursive:true});
await copyFile(here('reports.html'),here('dist/reports/index.html'));
for (const name of ['home.mjs','review.mjs','home.css','reports.mjs','reports.css']) {
  await copyFile(here(name),here('dist/assets/'+name));
}
await copyFile(here('home.html'),here('dist/index.html'));
for (const name of ['app.js','style.css','favicon.svg']) {
  await copyFile(here('../../app/ui/'+name), here('dist/assets/'+name));
}
const html = await readFile(here('../../app/ui/index.html'),'utf8');
await writeFile(here('dist/owner/index.html'),html
  .replace('<title>Agentic AppSec</title>', '<title>Owner tools · Agentic AppSec</title>')
  .replace('<a class="subtle-link" href="/docs">API docs ↗</a>', '<a class="subtle-link" href="/">Overview ↗</a>')
  .replace('id="repository"', 'id="repository" readonly')
  .replace('<label for="pr-number">', '<p class="hint">Other repository? <a href="/reports/">Open an existing security report ↗</a></p><label for="pr-number">')
  .replace(/<label for="pr-number">[\s\S]*?(?=<button class="primary")/,
    `<label for="pr-number">Pull request</label>
          <select id="pr-number" aria-describedby="pr-hint"><option value="">Latest pull request</option></select>
          <p class="hint" id="pr-hint">Enter your owner token to load recent pull requests. The newest is selected automatically.</p>
          `)
  .replace('Review a pull request.', 'Agentic AppSec Copilot')
  .replace('APPLICATION SECURITY', 'CONNECTED REPOSITORY')
  .replace('Choose a pull request on GitHub', 'Choose a pull request')
  .replace(/<div class="url-example">.*?<\/div>/, '')
  .replace('check the repository and enter the PR number.', 'then choose the latest pull request or select one by title.')
  .replace(/<summary>Where do I find my PR number\?<\/summary>[\s\S]*?(?=<\/details>)/,
    '<summary>Which pull request will run?</summary><p>The list loads the 30 most recently created pull requests, including closed ones. Check the selected title before starting. Choose an open pull request for patch approval.</p>')
  .replaceAll('data-hosted hidden', 'data-hosted'));
await writeFile(here('dist/_headers'), `/*
  Content-Security-Policy: default-src 'self'; connect-src 'self' https://api.github.com; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Cache-Control: no-cache
/reports/*
  Content-Security-Policy: default-src 'self'; connect-src 'none'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'none'
`);
