import {parseLink} from './review.mjs';

const categories = ['critical','high','medium','low','note','unknown'];
const limit = 5000;
const text = (s,n=300) => typeof s === 'string' ? s.replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g,' ').slice(0,n) : '';
function severity(value, score) {
  if (typeof score==='number' || (typeof score==='string' && /^\d{1,2}(\.\d+)?$/.test(score))) {
    const n=Number(score);
    if(n>0 && n<=10) return n>=9?'critical':n>=7?'high':n>=4?'medium':'low';
  }
  return categories.includes(value) ? value : 'unknown';
}
function requireFormat(condition) {
  if(!condition) throw new Error('Choose a SARIF 2.1.0 report or a GitHub code scanning alerts JSON export.');
}

export function importReport(data, link) {
  let repo;
  try {repo=parseLink(link).repo;} catch {throw new Error('Enter the GitHub repository URL or owner/project.');}
  const items=[], tools=new Set();
  let incomplete=false, bound=false;
  function bind(url) {
    if (!url) return;
    let actual;
    try {actual=parseLink(url).repo;} catch {throw new Error('The report lists an unsupported repository address.');}
    if (actual.toLowerCase()!==repo.toLowerCase()) throw new Error('The report names another repository. Check your link.');
    bound=true;
  }
  function add(tool, id, level, score, message, path, line) {
    if(items.length>=limit) throw new Error('Open a smaller report with up to 5,000 results.');
    const name=text(tool,100)||'Unknown tool';
    tools.add(name);
    items.push({tool:name,id:text(id,150)||'Unspecified rule',severity:severity(level,score),
      message:text(message,1600)||'No description supplied.',path:text(path,400)||'No location supplied',
      line:Number.isSafeInteger(line)&&line>0?line:null});
  }
  if (Array.isArray(data)) {
    requireFormat(data.length>0);
    for (const a of data) {
      requireFormat(a?.tool?.name && a.rule?.id && typeof a.state==='string');
      bind(a.repository?.html_url);
      if(a.state!=='open') continue;
      const instance=a.most_recent_instance;
      add(a.tool.name,a.rule.id,a.rule.security_severity_level,null,
        instance?.message?.text || a.rule.description,instance?.location?.path,instance?.location?.start_line);
    }
  } else {
    requireFormat(data?.version==='2.1.0' && Array.isArray(data.runs) && data.runs.length>0);
    for(const run of data.runs) {
      const driver=run?.tool?.driver;
      requireFormat(driver?.name && Array.isArray(run.results));
      tools.add(text(driver.name,100));
      for(const source of run.versionControlProvenance || []) bind(source.repositoryUri);
      if(run.invocations?.some(i=>i.executionSuccessful===false)) incomplete=true;
      const rules=new Map((driver.rules||[]).map(rule=>[rule.id,rule]));
      for(const result of run.results) {
        requireFormat(result && typeof result==='object' && result.message);
        const rule=rules.get(result.ruleId) || driver.rules?.[result.ruleIndex];
        const location=result.locations?.[0]?.physicalLocation;
        const artifact=location?.artifactLocation;
        add(driver.name,result.ruleId||rule?.id,result.level,
          result.properties?.['security-severity']??rule?.properties?.['security-severity'],
          result.message.text || result.message.markdown || rule?.shortDescription?.text,
          artifact?.uri || run.artifacts?.[artifact?.index]?.location?.uri,location?.region?.startLine);
      }
    }
  }
  items.sort((a,b)=>categories.indexOf(a.severity)-categories.indexOf(b.severity));
  return {repo,items,tools:[...tools],incomplete,bound,created:Date.now()};
}

if(typeof document!=='undefined') {
  const $=id=>document.getElementById(id);
  const make=(tag,label,cls='')=>{
    const node=document.createElement(tag);
    node.className=cls;
    node.textContent=label;
    return node;
  };
  const reports=new Map();
  let current=null, generation=0;
  function render() {
    const section=$('report-list');
    section.replaceChildren();
    const report=reports.get(current);
    $('loaded').hidden=!report;
    if(!report) return;
    $('repo-list').replaceChildren(...[...reports.keys()].map(k=>new Option(k,k)));
    $('repo-list').value=current;
    const query=$('filter-text').value.trim().toLowerCase(), level=$('level').value;
    const entries=report.items.filter(i=>(!level || level===i.severity) &&
      [i.tool,i.path,i.message,i.id].some(v=>v.toLowerCase().includes(query)));
    const count=Math.min(100,entries.length);
    $('report-summary').textContent=report.items.length+' results · '+report.tools.slice(0,4).join(', ')+
      ' · Showing '+count+' of '+entries.length+' matching';
    $('origin').textContent=(report.bound?'Repository name matched report metadata. ':'Repository label provided by you. ')+
      (report.incomplete?'At least one tool reported an incomplete run. ':'')+
      'Imported results cannot authorize a patch or push.';
    for (const i of entries.slice(0,count)) {
      const row=make('article','','issue');
      row.append(make('span',i.severity,'level '+i.severity),make('b',i.id),
        make('p',i.message),make('code',i.tool+' · '+i.path+(i.line? ' · Line '+i.line:'')));
      section.append(row);
    }
    if(!count) section.append(make('p','No results to display for this selection. Check the report coverage.'));
  }
  $('repo-list').onchange=()=>{current=$('repo-list').value;render();};
  $('level').onchange=$('filter-text').oninput=render;
  $('forget').onclick=()=>{
    generation++;
    reports.clear();
    current=null;
    $('load-report').reset();
    $('repo-list').replaceChildren();
    $('filter-text').value=$('level').value='';
    $('origin').textContent=$('report-summary').textContent='';
    $('message').textContent='Cleared all reports from this tab.';
    render();
  };
  $('load-report').onsubmit=async event=>{
    event.preventDefault();
    const id=++generation, file=$('file').files[0], link=$('repo').value;
    $('message').textContent='';
    try {
      if(!file || file.size>5*1024*1024) throw new Error('Choose a report under 5 MB.');
      const data=JSON.parse(await file.text());
      if (id!==generation) return;
      const report=importReport(data,link);
      current=report.repo;
      reports.delete(current);
      reports.set(current,report);
      if(reports.size>5) reports.delete(reports.keys().next().value);
      $('filter-text').value=$('level').value='';
      $('file').value='';
      $('message').textContent='Report opened for '+current+'.';
      render();
    } catch(e) {
      if(id!==generation) return;
      $('message').textContent=e.constructor===Error?e.message:'Could not read this report. Check the file format.';
    }
  };
}
