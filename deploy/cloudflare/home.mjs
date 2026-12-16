import {review,counts,example,historyKey,readHistory,saveHistory,retention} from './review.mjs';

const $=id=>document.getElementById(id);
const steps=[...document.querySelectorAll('[data-step]')];
const stages=[...document.querySelectorAll('.step-content article')];
let stage=0;
function selectStep(index) {
  stage=index;
  steps.forEach((step,i)=>{
    step.setAttribute('aria-pressed',String(i===stage));
    stages[i].hidden=i!==stage;
  });
  $('next-step').textContent=stage===steps.length-1?'Start over':'Next stage →';
  $('practice').textContent='';
}
steps.forEach((step,i)=>step.addEventListener('click',()=>selectStep(i)));
$('next-step').addEventListener('click',()=>selectStep((stage+1)%steps.length));
$('return-review').addEventListener('click',()=>{
  $('practice').textContent='Sample rejected. A revised patch would need fresh verification and independent review.';
});
$('try-approve').addEventListener('click',()=>{
  $('practice').textContent='Sample approved in this page only. A real fix would now be eligible for a separate push confirmation. Nothing was sent to GitHub.';
});
const el=(name,text,cls='')=>{
  const node=document.createElement(name);
  node.className=cls;
  node.textContent=text;
  return node;
};
const linkFor=r=>'https://github.com/'+r.repo+(r.pr ? '/pull/'+r.pr : '');
const label=r=>r.repo+(r.pr ? ' #'+r.pr : '');
const date=t=>new Date(t).toLocaleString(undefined,{dateStyle:'short',timeStyle:'short'});
let current, controller;
const notice=(text,error=false)=>{
  $('notice').textContent=text;
  $('notice').classList.toggle('error',error);
};

function showHistory() {
  $('history').replaceChildren();
  $('clear').hidden=true;
  try {
    const saved=readHistory(localStorage);
    $('clear').hidden=saved.length===0;
    for(const report of saved) {
      const button=el('button','','row');
      button.append(el('span',label(report)), el('small',report.sha.slice(0,7)+' · '+date(report.created)+' ↗'));
      button.addEventListener('click',()=>{
        if(Date.now()-report.created>=retention) {showHistory();return;}
        controller?.abort();
        $('link').value=linkFor(report);
        notice('');
        render(report);
      });
      $('history').append(button);
    }
  } catch {
    $('history-hint').textContent='Browser storage is unavailable. You can still download your report.';
    $('clear').hidden=false;
  }
}
function render(report) {
  current=report;
  const total=counts(report);
  $('project').textContent=label(report);
  $('meta').textContent=(report.pr?'Pull request':'Default branch')+' · Commit '+report.sha.slice(0,8)+' · '+date(report.created);
  $('source').href='https://github.com/'+report.repo+'/commit/'+report.sha;
  $('metrics').replaceChildren();
  for(const [type,title] of [['passed','Passed'],['attention','Needs attention'],['pending','In progress'],['skipped','Skipped or neutral']]) {
    const card=el('div','');
    card.append(el('strong',total[type],type),title);
    $('metrics').append(card);
  }
  $('summary').textContent=total.attention?'Review the flagged checks':
    total.pending?'Some checks are still running':
    report.partial?'Only some results are available':
    total.passed?'Published checks finished without a reported failure':
    total.skipped?'All available checks were skipped or neutral':'No public checks found for this commit';
  const hint=total.security ? 'Checks with security-related names: '+total.security+'.' :
    'No recognized security check names appeared in these results.';
  $('detail').textContent=(report.partial?'GitHub returned incomplete results. ':'')+
    hint+' This report uses published results only. It does not scan source code.';
  $('check-list').replaceChildren();
  for(const check of report.items) {
    const row=el('div','','row');
    row.append(el('span',check.label),el('b',check.state,check.group));
    $('check-list').append(row);
  }
  $('ai-result').textContent=report.explanation || '';
  $('ai-result').hidden=!report.explanation;
  $('explain').disabled=Boolean(report.explanation);
  $('report').hidden=false;
  $('report').scrollIntoView({block:'nearest'});
}

async function run(value) {
  controller?.abort();
  const request=new AbortController();
  controller=request;
  const timer=setTimeout(()=>request.abort('timeout'),22000);
  notice('Reading published results from GitHub…');
  $('start').disabled=true;
  $('report').hidden=true;
  current=null;
  try {
    const report=await review(value,request.signal);
    if (controller!==request || request.signal.aborted) return;
    render(report);
    notice('');
    try { saveHistory(localStorage,report); showHistory(); }
    catch { notice('Report ready. Browser storage is unavailable, so download a copy to keep it.'); }
  } catch(error) {
    if(controller!==request) return;
    if(request.signal.aborted) {
      if(request.signal.reason==='timeout') notice('GitHub took too long. Try again.',true);
    } else notice(error instanceof TypeError?'Could not reach GitHub. Check your connection and try again.':error.message,true);
  } finally {
    clearTimeout(timer);
    if(controller===request) $('start').disabled=false;
  }
}

$('review-form').addEventListener('submit',event=>{event.preventDefault(); run($('link').value);});
$('example').addEventListener('click',()=>{ $('link').value=example; run(example); });
$('refresh').addEventListener('click',()=>{ $('link').value=linkFor(current); run($('link').value); });
$('clear').addEventListener('click',()=>{
  try {
    controller?.abort();
    localStorage.removeItem(historyKey);
    showHistory();
    current=null;
    $('report').hidden=true;
    $('link').value='';
    notice('Browser history cleared.');
  } catch {notice('This browser blocked access to saved reports.',true);}
});
$('download').addEventListener('click',()=>{
  const url=URL.createObjectURL(new Blob([JSON.stringify(current,null,2)],{type:'application/json'}));
  const a=document.createElement('a');
  a.download='appsec-'+current.sha.slice(0,8)+'.json';
  a.href=url;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
});
$('explain').addEventListener('click',async()=>{
  const report=current;
  const output=$('ai-result');
  output.hidden=false;
  output.textContent='Asking Gemini to explain the totals…';
  $('explain').disabled=true;
  try {
    const response=await fetch('/api/public/explain',{method:'POST',
      headers:{'Content-Type':'application/json'},credentials:'omit',
      body:JSON.stringify({...counts(report),partial:report.partial})});
    if(!response.ok) throw new Error();
    const result=await response.json();
    if(current!==report) return;
    output.textContent=result.explanation;
    report.explanation=result.explanation;
    try {
      const saved=readHistory(localStorage);
      const match=saved.find(r=>r.repo===report.repo && r.sha===report.sha &&
        r.pr===report.pr && r.created===report.created);
      if(match) {
        match.explanation=result.explanation;
        localStorage.setItem(historyKey, JSON.stringify(saved));
        showHistory();
      }
    } catch { /* The on-screen report remains downloadable. */ }
  } catch {
    if(current===report) {
      output.textContent='Free AI explanations are temporarily unavailable. Open the commit on GitHub for details of individual checks.';
      $('explain').disabled=false;
    }
  }
});
window.addEventListener('storage',showHistory);
window.addEventListener('pageshow',showHistory);
setInterval(showHistory,60000);
showHistory();
