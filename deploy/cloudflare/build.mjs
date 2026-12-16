import {mkdir, copyFile, readFile, writeFile, appendFile} from 'node:fs/promises';
const here = path => new URL(path, import.meta.url);
await mkdir(here('dist/assets/'), {recursive:true});
for (const name of ['app.js','style.css']) {
  await copyFile(here('../../app/ui/'+name), here('dist/assets/'+name));
}
const html = await readFile(here('../../app/ui/index.html'),'utf8');
await writeFile(here('dist/index.html'),html
  .replace('id="repository"', 'id="repository" readonly')
  .replace('Enter a repository and pull request to start.', 'Enter a pull request number or open a recent scan.')
  .replace('Scan a pull request, inspect each finding, and review AI assisted analysis and proposed fixes when enabled.',
    'Scan a pull request, review Gemini’s analysis and inspect proposed fixes that pass Docker verification.')
  .replace('<p id="notice"', '<button type="button" id="recent-button">Recent scans</button><div id="recent"></div><p id="notice"'));
await appendFile(here('dist/assets/style.css'), '\n#recent-button,#recent button{margin-top:10px;width:100%}#recent button{font-size:12px;height:auto;min-height:36px;white-space:normal}input[readonly]{color:#adc0dc}\n');
await writeFile(here('dist/_headers'), `/*
  Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Cache-Control: no-cache
`);
