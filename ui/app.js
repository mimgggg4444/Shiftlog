'use strict';
const $=id=>document.getElementById(id);
const data=JSON.parse($('payload').textContent);
const {rows,changes,alerts,baseline,labels,names,metrics,bench,soc_ops}=data;
const events=Object.fromEntries(rows.map(e=>[e.id,e]));
const colors=['#426fea','#12ad9e','#9174df','#f5ae4b'];
const sources=['Windows','IAM','VPN'];
const clock=s=>s.slice(11,19), fmt=n=>n.toLocaleString('en-US');
const escapeText=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icons={
 home:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
 search:'M16.5 16.5 21 21 M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0',
 rules:'M3 6h4m4 0h10M3 12h11m4 0h3M3 18h6m4 0h8M7 4h4v4H7zM14 10h4v4h-4zM9 16h4v4H9z',
 report:'M5 3h10l4 4v14H5z M14 3v5h5M9 12h6m-6 4h5',
 key:'M4 10h16v11H4z M7 10V7a5 5 0 0 1 10 0v3M12 14v3',
 learn:'m2 8 10-5 10 5-10 5z M6 11v6q6 5 12 0v-6M22 8v8',
 cal:'M4 5h16v16H4zM4 10h16M8 3v4m8-4v4',
 download:'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',
 db:'M3 6a9 3 0 0 0 18 0 9 3 0 0 0-18 0v12a9 3 0 0 0 18 0V6M3 12a9 3 0 0 0 18 0',
 pulse:'M2 12h5l3-8 4 16 3-8h5',
 warn:'m12 3 10 17H2zM12 9v4m0 3v.1',
 check:'M3 12a9 9 0 1 1 18 0 9 9 0 1 1-18 0m5 0 3 3 5-6',
 close:'M6 6l12 12M18 6 6 18', arrow:'M4 12h16m-6-6 6 6-6 6',
 sql:'M8 6 2 12l6 6M16 6l6 6-6 6M14 4l-4 16',
 ops:'M12 3l8 4v5c0 5-3.5 8.5-8 9-4.5-.5-8-4-8-9V7l8-4z'
};
const icon=(k,size=18)=>`<svg class="ico" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${icons[k]}"/></svg>`;
const menus=[
 ['home','관제 대시보드','Shift overview'],['search','이벤트 탐색기','Event explorer'],
 ['report','인수인계','Shift handover'],['rules','탐지 규칙 평가','Detection quality'],
 ['sql','SQL 조사 노트','Investigation queries'],['ops','실무 운영 · SOP','SOC operations & WAF'],
 ['key','서명 전환','Cryptography migration'],['learn','면접 실습','Triage exercise']
];
const statuses=['미검토','조사 중','상위 보고','정상 종결'];
const rules={
 R01:['10분 안에 동일 계정·IP·호스트에서 5회 이상 인증에 실패한 뒤 로그인에 성공했습니다.','비밀번호 변경 이력과 기기, 사용자 확인 결과를 대조하세요. 성공 직후 접근한 자산도 확인하세요.'],
 R02:['5분 안에 같은 IP에서 서로 다른 6개 이상 계정의 인증이 실패했습니다. 마지막 실패 시점을 기준으로 표시합니다.','공용 NAT와 설정 변경 여부를 확인하세요. 같은 IP의 성공 기록과 각 계정 소유자의 확인이 필요합니다.'],
 R03:['관리자 역할이 부여됐습니다. 승인 내역과 실제 작업자가 일치하는지 확인하세요.','자동화 위임 여부와 권한 사용 내역을 IAM 담당자에게 요청하세요. 변경 승인 유효 시간도 확인하세요.'],
 R04:['동일 계정·IP에서 MFA 초기화 후 30분 안에 VPN 접속에 성공했습니다.','본인이 요청했는지 별도 연락망으로 확인하세요. VPN 세션과 이후 권한 변경 이력을 함께 보존하세요.']
};
const storageKey='shiftlog-20261118-v1';
let records={},writable=true;
try{records=JSON.parse(localStorage.getItem(storageKey)||'{}')||{};}catch{writable=false;}
let page='home',selected='R04-E1170',filter='전체',statusFilter='',search='',source='',action='',offset=0,qIndex=0,opsTab='waf',ruleIdx=0,answers=[],msgTimer;
const record=a=>records[a.id]||{status:'미검토',note:'',owner:'',next:''};
const badge=(t,cls='')=>`<span class="badge ${cls}">${escapeText(t)}</span>`;
const statusBadge=a=>badge(record(a).status,['','info','bad','good'][statuses.indexOf(record(a).status)]||'');
const tag=a=>badge(a.severity,a.severity);
const btn=(text,act,value='',cls='')=>`<button class="${cls}" data-act="${act}" data-value="${escapeText(value)}">${text}</button>`;
const options=(items,val)=>items.map(t=>`<option ${val===t?'selected':''}>${escapeText(t)}</option>`).join('');
const table=(heads,body,cls='')=>`<div class="tablebox"><table class="${cls}"><thead><tr>${heads.map(h=>`<th>${h}</th>`).join('')}</tr></thead><tbody>${body}</tbody></table></div>`;
function toast(msg){
 $('toast').textContent=msg;$('toast').className='show';clearTimeout(msgTimer);
 msgTimer=setTimeout(()=>$('toast').className='',3000);
}
function download(name,txt,type='text/plain'){
 const link=document.createElement('a');
 link.href=URL.createObjectURL(new Blob([txt],{type:type+';charset=utf-8'}));
 link.download=name;document.body.append(link);link.click();link.remove();
 setTimeout(()=>URL.revokeObjectURL(link.href),3000);
}
function modal(title,body){
 $('modal').innerHTML=`<div class="between"><h2>${title}</h2>${btn(icon('close')+' 닫기','close','','iconbtn')}</div>${body}`;
 $('modal').showModal();
}
function nav(){
 $('nav').innerHTML=menus.map(([key,label],i)=>(i===0||i===3||i===6?`<div class="navgroup">${i===0?'Operations':i===3?'Analysis':'Lab'}</div>`:'')+
 `<button data-act="nav" data-value="${key}" class="${page===key?'active':''}" ${page===key?'aria-current="page"':''}>${icon(key,19)}${label}</button>`).join('');
 const meta=menus.find(m=>m[0]===page);
 $('title').textContent=meta[1];$('over').textContent=meta[2];
 $('date').innerHTML=icon('cal',16)+'2026. 11. 18 &nbsp; 주간 근무 &nbsp;·&nbsp; KST';
 $('export').innerHTML=icon('download',16)+'보고서 저장';
}
function spark(items,color){
 const counts=Array(18).fill(0);
 for(const e of items)counts[(+e.ts.slice(11,13)-9)*2+Math.floor(+e.ts.slice(14,16)/30)]++;
 const max=Math.max(1,...counts);
 const path=counts.map((v,i)=>`${i?'L':'M'}${i*5} ${26-v/max*23}`).join(' ');
 return `<svg class="spark" width="84" height="31" viewBox="0 0 85 31" aria-hidden="true"><path fill="${color}15" d="${path} L85 31H0Z"/><path d="${path}" fill="none" stroke="${color}" stroke-width="1.8" stroke-linejoin="round"/></svg>`;
}
function stats(){
 const p1=alerts.filter(a=>a.severity==='P1'), done=alerts.filter(a=>record(a).status!=='미검토');
 return `<div class="stats">${[['수집 이벤트',rows,'db','#3368e4'],['검토 대상 경보',alerts,'pulse','#7351cf'],['긴급 경보 · P1',p1,'warn','#df4b57'],['검토 시작',done,'check','#0e9a89']].map(([name,list,ic,col],i)=>`<div class="metric"><div class="between"><label>${name}</label><span class="box" style="background:${col}13;color:${col}">${icon(ic,19)}</span></div><div><strong>${fmt(list.length)}</strong><span class="small">${i===3?'/ '+alerts.length+'건':'건'}</span></div>${spark(list,col)}</div>`).join('')}</div>`;
}
function plot(){
 const data=Array.from({length:36},()=>[0,0,0]);
 rows.forEach(r=>data[(+r.ts.slice(11,13)-9)*4+Math.floor(+r.ts.slice(14,16)/15)][sources.indexOf(r.source)]++);
 const peak=Math.ceil(Math.max(...data.map(x=>x.reduce((a,b)=>a+b,0)))/20)*20;
 const W=Math.max(265,($('plot')?.clientWidth||600)-38),left=32,slot=(W-left-15)/36,y=v=>123-v/peak*111;
 const text=(x,y,t,anchor)=>`<text x="${x}" y="${y}" text-anchor="${anchor}" font-size="11" fill="#75869e" font-family="Segoe UI">${t}</text>`;
 let svg='';
 for(let i=0;i<=4;i++){
   const n=peak*i/4;
   svg+=`<line x1="${left}" y1="${y(n)}" x2="${W-10}" y2="${y(n)}" stroke="#e3e9f1" stroke-dasharray="${i?'3 3':'0'}"/>`+text(24,y(n)+4,n,'end');
 }
 data.forEach((bucket,i)=>{
  const x=left+i*slot;let total=0;
  const hm=String(9+Math.floor(i/4)).padStart(2,'0')+':'+String(i%4*15).padStart(2,'0');
  if(i%(W>480?4:8)===0)svg+=text(x,145,hm,'middle');
  const title=hm+' · '+sources.map((s,j)=>s+' '+bucket[j]+'건').join(' / ');
  svg+=`<g class="bar"><title>${title}</title>`;
  bucket.forEach((n,j)=>{total+=n;svg+=`<rect x="${x+slot*.15}" y="${y(total)}" width="${slot*.69}" height="${n*111/peak}" fill="${[colors[0],colors[1],colors[3]][j]}" rx="1.2"/>`;});
  svg+=`<rect class="hit" x="${x}" y="0" width="${slot}" height="126"/></g>`;
 });
 if(W>480)svg+=text(W-1,145,'18:00','end');
 return `<svg viewBox="0 0 ${W} 153" role="img" aria-label="15분 간격, Windows 615건, IAM 483건, VPN 102건">${svg}</svg>`;
}
function donut(){
 let start=0;const counts=Object.keys(names).map(k=>alerts.filter(a=>a.rule===k).length);
 return `<div class="distribution"><div class="donut"><svg viewBox="0 0 120 120" width="100%" aria-hidden="true">${counts.map((n,i)=>{
  const arc=n/alerts.length*100, offset=start;start+=arc;
  return `<circle cx="60" cy="60" r="50" pathLength="100" transform="rotate(-90 60 60)" stroke="${colors[i]}" stroke-width="13" fill="none" stroke-dasharray="${arc-.85} ${100-arc+.85}" stroke-dashoffset="${-offset}"/>`;
 }).join('')}</svg><div><strong>${alerts.length}</strong><small>경보</small></div></div><div class="counts">${Object.entries(names).map(([k,n],i)=>btn(`<span><i class="dot" style="--c:${colors[i]}"></i>${n}</span><b>${counts[i]}</b>`,'filter',k)).join('')}</div></div>`;
}
function dashboard(){
 const list=alerts.filter(a=>(filter==='전체'||a.severity===filter||a.rule===filter)&&(!statusFilter||record(a).status===statusFilter));
 if(!list.some(a=>a.id===selected))selected=list[0]?.id||'';
 return `<div class="stack">${stats()}<div class="grid split">
  <div class="card"><div class="cardtop"><h2>이벤트 추이 <span class="small">15분 단위</span></h2><div class="legend">${sources.map((s,i)=>`<span><i class="dot" style="--c:${[colors[0],colors[1],colors[3]][i]}"></i>${s}</span>`).join('')}</div></div><div class="plot" id="plot"></div></div>
  <div class="card"><div class="cardtop"><h2>규칙별 경보</h2>${btn('규칙 평가 '+icon('arrow',14),'nav','rules','text minor')}</div>${donut()}</div>
 </div><div class="grid split" id="work">
 <div class="card"><div class="cardtop"><h2>경보 목록 <span class="small">${list.length}건</span></h2>
 <div class="flex"><div class="tabs">${['전체','P1','P2',...(names[filter]?[filter]:[])].map(f=>btn(f,'filter',f,filter===f?'active':'')).join('')}</div>
 <select id="statusFilter" aria-label="검토 상태" style="font-size:12px;padding:6px"><option value="">모든 상태</option>${options(statuses,statusFilter)}</select></div></div>
 <div class="tablebox"><table class="alerts"><thead><tr><th>시각</th><th>등급</th><th>탐지 규칙</th><th class="optional">대상</th><th class="addr">출발지 IP</th><th>상태</th></tr></thead>
 <tbody>${list.map(a=>`<tr tabindex="0" data-act="alert" data-value="${a.id}" class="${a.id===selected?'selected':''}"><td class="num">${clock(a.ts)}</td><td>${tag(a)}</td><td><b>${names[a.rule]}</b></td><td class="optional">${a.rule==='R02'?new Set(a.evidence.map(e=>events[e].user)).size+'개 계정':a.user}</td><td class="addr mono">${a.ip}</td><td>${statusBadge(a)}</td></tr>`).join('')}</tbody></table></div>
 ${list.length?'':`<div class="empty">해당 조건의 경보가 없습니다. ${btn('조건 초기화','clear','','text')}</div>`}</div>
 <div class="card detail" id="detail">${detail(list.find(a=>a.id===selected))}</div>
 </div><div class="small">2026. 11. 18 &nbsp; 09:00 – 18:00 KST &nbsp;·&nbsp; 가상 기업의 모의 교대 기록 &nbsp;·&nbsp; 승인 일치 ${baseline.length-alerts.length}건 제외 &nbsp;·&nbsp; 추세선은 발생 시각 기준</div></div>`;
}
function detail(a){
 if(!a)return '<div class="empty">검토할 경보를 선택하세요.</div>';
 const context=alerts.filter(b=>b.id!==a.id&&(b.user===a.user||b.ip===a.ip));
 const r=record(a),ev=a.evidence.map(id=>events[id]);
 const candidates=changes.filter(c=>c.user===a.user && (ev.some(e=>e.action===c.action)||context.some(b=>b.evidence.some(id=>events[id].action===c.action))));
 const approvals=candidates.map(c=>{
  const direct=ev.find(e=>e.action===c.action);
  const target=direct||context.flatMap(b=>b.evidence.map(id=>events[id])).find(e=>e.action===c.action&&e.user===c.user);
  if(!target)return '';
  const diffs=['actor','host','ip'].filter(k=>target[k]!==c[k]).map(k=>`${k==='actor'?'작업자':k} 불일치 · 승인 ${c[k]} / 실제 ${target[k]}`);
  if(c.start>target.ts||target.ts>c.end)diffs.push('승인 시간 이탈');
  return `<div class="note ${diffs.length?'amber':'sub'}"><b>${direct?'':'연관 권한 변경 · '}${c.ticket} · ${target.id} 대조</b>${diffs.join('<br>')||'승인 조건 일치'}<br>${clock(c.start)} – ${clock(c.end)} · ${c.action}</div>`;
 }).join('');
 return `<div class="pad"><div class="between"><div class="inline">${tag(a)}<span class="mono minor">${a.id}</span></div>${statusBadge(a)}</div>
 <h2>${names[a.rule]}</h2>
 <div class="flex">${a.rule==='R02'?'':btn(a.user,'pivot',a.user,'text')}${btn(a.ip+' '+icon('search',13),'pivot',a.ip,'text')}<small>${a.host}</small></div>
 <p class="summary">${rules[a.rule][0]}</p></div>
 <div class="section"><div class="between"><h3>근거 타임라인</h3><small>한국 시각</small></div>
 <ul class="timeline">${ev.map(e=>`<li><span class="mono minor">${clock(e.ts)}</span><div>${e.detail}<small>${e.source} · ${e.actor} &nbsp; ${btn(e.id,'raw',e.id,'text')}</small></div></li>`).join('')}</ul>
 ${context.map(b=>`<div style="margin-top:12px">${btn('연관 경보 · '+clock(b.ts)+' '+names[b.rule]+' '+icon('arrow',14),'related',b.id,'text')}</div>`).join('')}</div>
 <div class="section">${a.rule==='R04'&&!candidates.some(c=>c.action==='mfa_reset')?'<div class="note sub">MFA 초기화 승인 내역 없음</div>':''}${approvals||(['R03'].includes(a.rule)?'<div class="note sub">권한 부여 승인 내역 없음</div>':'')}<p class="hint">${rules[a.rule][1]}</p></div>
 <div class="section"><div class="between"><h3>검토 기록</h3>${btn('인수인계 보기','nav','report','text')}</div>
 <label class="field" for="note">근거 및 판단</label><textarea id="note" maxlength="1200" placeholder="확인한 사실과 아직 모르는 점을 구분해 기록하세요.">${escapeText(r.note)}</textarea>
 <label class="field" for="owner">인계 담당 · 다음 조치</label><div class="stack" style="gap:8px"><input id="owner" maxlength="60" value="${escapeText(r.owner)}" placeholder="예) IAM 담당자"><input id="next" aria-label="다음 조치" maxlength="250" value="${escapeText(r.next)}" placeholder="예) 사용자 확인 후 18:15 재보고">
 <div class="formrow"><select id="verdict" aria-label="검토 결과">${options(statuses,r.status)}</select>${btn('기록 저장','save',a.id,'primary')}</div>
 ${btn(icon('report',16)+'이 사건의 분석서 인쇄 · PDF','printForm',a.id)}</div></div>`;
}
function printCase(id){
 const a=alerts.find(x=>x.id===id),r=record(a),author=$('author').value.trim();
 const ev=a.evidence.map(e=>events[e]);
 const linked=alerts.filter(x=>x.id!==id&&(x.ip===a.ip||x.user===a.user));
 const tickets=changes.filter(c=>c.user===a.user);
 $('casePrint').innerHTML=`<div class="between"><h2>Shiftlog &nbsp; / &nbsp; 보안관제 사건 분석서</h2><b>${escapeText(author||'모의 관제 실습')}</b></div>
 <div class="divider"></div><div class="over">2026. 11. 18 &nbsp; KST &nbsp; · &nbsp; ${a.id} &nbsp; · &nbsp; ${a.severity}</div>
 <h1>${names[a.rule]} &nbsp; ${statusBadge(a)}</h1>
 <p>${a.ip} &nbsp; / &nbsp; ${a.host} &nbsp; / &nbsp; ${a.rule==='R02'?'다계정':a.user}</p>
 <h3>01 &nbsp; 관측 기록</h3>${table(['시각','ID','출처','대상','작업자','관측 내용'],ev.map(e=>`<tr><td>${clock(e.ts)}</td><td>${e.id}</td><td>${e.source}</td><td>${e.user}</td><td>${e.actor}</td><td>${e.detail}</td></tr>`).join(''))}
 ${linked.map(x=>`<p>연관 경보 &nbsp; ${x.id} · ${clock(x.ts)} · ${names[x.rule]} · 작업자 ${events[x.evidence.at(-1)].actor}</p>`).join('')}
 ${tickets.map(c=>`<p>승인 대장 &nbsp; ${c.ticket} · ${c.action} · ${clock(c.start)} – ${clock(c.end)} · 지정 작업자 ${c.actor}</p>`).join('')}
 <h3>02 &nbsp; 분석 근거와 판단</h3><div class="analysisText">${escapeText(r.note)}</div>
 <h3>03 &nbsp; 인수인계</h3><div class="analysisText"><b>담당 &nbsp; </b>${escapeText(r.owner||'미지정')}<br><b>다음 조치 &nbsp; </b>${escapeText(r.next||'미기록')}</div>
 <div class="divider"></div><small>가상 기업의 합성 데이터에 대한 실습 기록입니다. 실제 조치나 전자서명이 포함되지 않습니다.</small>`;
 const sheet=$('casePrint');
 sheet.classList.add('measure');
 sheet.style.zoom='1';
 const zoom=Math.min(1,956/sheet.scrollHeight);
 sheet.classList.remove('measure');
 if(zoom<.71){toast('한 장에 담기에는 내용이 깁니다. 판단 기록의 줄 수를 줄여 주세요.');return;}
 sheet.style.zoom=zoom;
 document.body.classList.add('printing');window.print();
}
window.addEventListener('afterprint',()=>{document.body.classList.remove('printing');$('casePrint').replaceChildren();});


function matches(){
 const q=search.trim().toLowerCase();
 return rows.filter(e=>(!source||source===e.source)&&(!action||action===e.action)&&(!q||Object.values(e).some(v=>v.toLowerCase().includes(q)))).reverse();
}
function searchResults(){
 const found=matches(),last=Math.max(0,Math.ceil(found.length/25)-1);
 offset=Math.min(offset,last);
 const content=found.slice(offset*25,offset*25+25).map(e=>`<tr data-act="raw" data-value="${e.id}" tabindex="0"><td class="mono">${e.id}</td><td class="num">${clock(e.ts)}</td><td>${badge(e.source,'info')}</td><td>${e.user}</td><td class="mono">${e.ip}</td><td>${e.host}</td><td>${e.actor}</td><td>${e.detail}</td></tr>`).join('');
 return `<div class="cardtop"><h2>이벤트 <span class="small">${fmt(found.length)}건 · 최신순</span></h2><div class="inline"><button data-act="prev" ${offset?'':'disabled'}>이전</button><span class="small">${offset+1} / ${last+1}</span><button data-act="next" ${offset===last?'disabled':''}>다음</button></div></div>`+
 (content?table(['ID','시각','출처','대상 계정','출발지 IP','호스트','작업자','상세'],content):'<div class="empty">검색 결과가 없습니다.</div>');
}
function explorer(){
 return `<div class="stack"><div class="card pad"><div class="flex">
 <input type="search" id="query" aria-label="이벤트 검색" placeholder="계정, IP, 이벤트 ID 또는 설명 검색" value="${escapeText(search)}">
 <select id="source" aria-label="출처"><option value="">모든 출처</option>${options(sources,source)}</select>
 <select id="action" aria-label="행위"><option value="">모든 행위</option>${options([...new Set(rows.map(e=>e.action))],action)}</select>
 ${btn('초기화','clearsearch')}${btn('JSONL 저장','jsonl','','primary')}</div><p class="hint">행을 누르면 정규화한 원문과 연결된 경보가 열립니다. 검색어는 각 필드의 부분 문자열과 비교합니다.</p></div>
 <div id="results" class="card">${searchResults()}</div></div>`;
}
function raw(id){
 const e=events[id], linked=alerts.filter(a=>a.evidence.includes(id));
 modal('이벤트 원문 · '+id,`<p class="hint">공통 필드로 정리한 합성 이벤트</p><pre>${escapeText(JSON.stringify(e,null,2))}</pre><div class="divider"></div><div class="flex">${btn('계정 '+e.user,'pivot',e.user)}${btn('IP '+e.ip,'pivot',e.ip)}${linked.map(a=>btn(a.id+' 열기','related',a.id,'primary')).join('')}</div>`);
}
function handover(){
 const reviewed=alerts.filter(a=>record(a).status!=='미검토');
 const open=alerts.filter(a=>record(a).status!=='정상 종결');
 return `<div class="stack"><div class="card pad copy"><div class="between"><h2>주간 → 야간 인계</h2>${badge('2026. 11. 18 · 18:00 KST','info')}</div>
 <p>검토를 시작한 경보 <strong>${reviewed.length}건</strong> · 미종결 <strong>${open.length}건</strong> · 상위 보고 <strong>${alerts.filter(a=>record(a).status==='상위 보고').length}건</strong></p>
 <p>경보를 열어 근거와 담당자, 다음 조치를 저장하세요. 상단의 ‘보고서 저장’은 현재 기록을 마크다운 파일로 내려받습니다. 실제 전파나 계정 조치는 실행되지 않습니다.</p>
 <div class="flex" style="margin-top:13px">${btn('작성 예시 열기','example')}${btn('서명된 예시 원문 저장','original')}${btn('서명 검증 방법 '+icon('arrow',14),'nav','key','text')}</div></div>
 <div class="card"><div class="cardtop"><h2>인계 목록</h2><small>분석 기록은 이 브라우저에서만 사용됩니다.</small></div>
 ${table(['경보','상태','대상','근거 및 판단','담당','다음 조치'],alerts.map(a=>{
 const r=record(a);
 return `<tr tabindex="0" data-act="related" data-value="${a.id}"><td>${tag(a)} <b>${a.id}</b></td><td>${statusBadge(a)}</td><td>${a.rule==='R02'?a.ip:a.user}</td>${['note','owner','next'].map(k=>`<td style="white-space:pre-wrap;max-width:300px;overflow-wrap:anywhere">${escapeText(r[k]||'—')}</td>`).join('')}</tr>`;
 }).join(''))}</div>
 <div class="between"><small>개인정보나 실제 고객 자료를 입력하지 마세요. 브라우저 설정에 따라 로컬 저장이 제한될 수 있습니다.</small>${btn('실습 기록 초기화','reset')}</div></div>`;
}
function exportReport(){
 let md=`# Shiftlog 주간 인수인계 · 2026-11-18 18:00 KST\n\n합성 로그 실습 · 서명 전 · 실제 전파 및 조치 없음\n\n수집 ${rows.length}건 / 승인 일치 제외 ${baseline.length-alerts.length}건 / 검토 경보 ${alerts.length}건\n\n`;
 const safe=s=>s?escapeText(s.replace(/[\\*_[\]`#+!|~]/g,'\\$&').replace(/\s+/g,' ')):'미기록';
 for(const s of ['상위 보고','조사 중','미검토','정상 종결']){
  const group=alerts.filter(a=>record(a).status===s);
  if(!group.length)continue;
  md+=`## ${s} · ${group.length}건\n\n`;
  for(const a of group){
   const r=record(a);
   md+=`### ${a.severity} · ${a.id} ${names[a.rule]}\n\n- ${clock(a.ts)} / ${a.rule==='R02'?'다계정':a.user} / ${a.ip} / ${a.host}\n- 근거 ID ${a.evidence.join(', ')}\n- 판단 ${safe(r.note)}\n- 담당 ${safe(r.owner)}\n- 다음 조치 ${safe(r.next)}\n\n`;
  }
 }
 download('my-handover.md',md,'text/markdown');
}
function rulesView(){
 const {before,after}=metrics;
 const off=labels.filter(l=>!alerts.some(a=>a.id===l.rule+'-'+l.trigger)&&l.positive);
 const fp=labels.filter(l=>alerts.some(a=>a.id===l.rule+'-'+l.trigger)&&!l.positive);
 return `<div class="stack"><div class="card"><div class="cardtop"><h2>승인 대조 전후</h2>${badge('사후 정답 비교 · 합성 사례 20건','info')}</div>
 ${table(['탐지 정책','경보','정탐 TP','오탐 FP','미탐 FN','정밀도','재현율'],[before,after].map((m,i)=>`<tr><td><b>${i?'승인 일치 제외':'기본 규칙'}</b></td><td>${m.tp+m.fp}</td><td>${m.tp}</td><td>${m.fp}</td><td>${m.fn}</td><td><b>${m.precision}%</b></td><td>${m.recall}%</td></tr>`).join(''))}
 <div class="section copy">정밀도는 경보 중 정탐 비율, 재현율은 양성 사례 중 탐지한 비율입니다. 측정 단위는 규칙과 발생 이벤트 ID의 쌍입니다. 같은 사건에 속한 두 경보도 따로 셉니다. 정답지는 탐지 이후에만 대조했습니다. 소규모 고정 표본이므로 운영 성능을 예측할 수 없습니다.</div></div>
 <div class="grid even"><div class="card pad copy"><h2>남은 오탐 · ${fp.length}건</h2>${fp.map(l=>`<p>${btn(l.rule+'-'+l.trigger,'related',l.rule+'-'+l.trigger,'text')} &nbsp;${l.reason}</p>`).join('')}</div>
 <div class="card pad copy"><h2>놓친 사례 · ${off.length}건</h2>${off.map(l=>`<p>${btn(l.rule+'-'+l.trigger,'pivot',events[l.trigger].user,'text')} &nbsp;${l.reason}</p>`).join('')}</div></div>
 <div class="card pad copy"><h2>상관분석 규칙</h2>${Object.keys(rules).map(k=>`<p><strong>${k} · ${names[k]}</strong> &nbsp;${rules[k][0]}</p>`).join('')}
 <p>R01은 성공할 때 실패 집계를 비웁니다. R02는 같은 IP의 추가 경보를 15분간 보류합니다. R03과 R04는 대상 계정, 작업자, 호스트, 행위, IP, 승인 기간을 모두 대조합니다. R04에서는 초기화 시각과 작업자를 사용합니다.</p></div>
 <div class="card"><div class="cardtop"><h2>승인과 일치해 제외한 기록</h2><small>검토 데이터는 보존</small></div>
 ${table(['경보','시각','작업자','대상','변경 승인','대조한 이벤트'],baseline.filter(a=>a.ticket).map(a=>`<tr><td>${a.id}</td><td>${clock(a.ts)}</td><td>${events[a.evidence[0]].actor}</td><td>${a.user}</td><td>${a.ticket}</td><td>${btn(a.evidence[0],'raw',a.evidence[0],'text')}</td></tr>`).join(''))}
 <div class="section copy">승인서가 탈취되거나 승인 범위보다 넓은 역할이 부여될 수 있습니다. 이 실습은 역할명이나 세션 ID까지 검증하지 않습니다. 실제 적용 전에는 일치 건을 별도 검토하고 예외 만료와 승인 무결성을 확인해야 합니다.</div></div></div>`;
}
function sqlView(){
 const q=data.queries[qIndex], titles=['계정 타임라인','승인 대조','다계정 실패','미탐 후보'];
 return `<div class="stack"><div class="card pad"><div class="between"><h2>SQLite 조사 기록</h2>${btn('SQL 저장','sqlfile')}</div><p class="hint">빌드 중 output/shiftlog.sqlite에서 실행한 결과입니다. 동일 질의를 shiftlog/queries.sql에 수록했습니다.</p><div class="flex" style="margin-top:16px">${titles.map((t,i)=>btn('0'+(i+1)+' '+t,'sql',i,qIndex===i?'primary':'')).join('')}</div>
 <pre>${escapeText(q.sql)}</pre></div>
 <div class="card"><div class="cardtop"><h2>조회 결과 <span class="small">${q.rows.length}행</span></h2></div>
 ${q.rows.length?table(Object.keys(q.rows[0]),q.rows.map(r=>`<tr>${Object.values(r).map(t=>`<td>${escapeText(t??'—')}</td>`).join('')}</tr>`).join('')):''}
 <div class="section copy">${['E1159와 E1170의 간격은 8분 12초입니다. E1176에서는 같은 계정이 권한을 부여받았으나 작업자는 svc.sync입니다.','CHG-1817은 작업자가 다르고 CHG-1816은 유효 시간이 지났습니다. 티켓 번호 유무만 확인하면 두 건을 놓칠 수 있습니다.','인증 실패 횟수와 서로 다른 계정 수를 구분합니다. 지사 공용 주소처럼 정상 사용자 여럿이 한 주소를 공유할 수 있습니다.','관찰 범위를 40분으로 늘리면 새로운 후보가 1건 생깁니다. 다른 날짜의 정상 접속량과 오탐 비용을 확인한 뒤 임계값을 바꿔야 합니다.'][qIndex]}</div></div></div>`;
}
function cryptoView(){
 if(!bench)return '<div class="card pad">서명 계측 자료가 없습니다. 프로젝트 폴더에서 python build.py --sign 명령으로 생성할 수 있습니다.</div>';
 const policies=['기존 RSA-PSS','이중 서명 · 두 검증 필수','ML-DSA-65 전용'];
 return `<div class="stack"><div class="card pad copy"><div class="between"><h2>관제 보고서의 양자내성 서명 전환</h2>${badge('실측 · 로컬 CPU','good')}</div>
 <p>Node.js crypto에서 발행한 RSA-PSS 문서는 Python에서 기존 서명을 먼저 검증합니다. 이관 서비스가 별도 ML-DSA-65 키로 원문과 이관 기록에 서명합니다. 새 문서를 발행하는 경로에서는 수신자가 설정한 정책에 맞는 서명만 받아들입니다.</p>
 <p>아래 표는 Python 발행기에서 동일한 예시 보고서 ${fmt(bench.report_bytes)}바이트를 정책별 ${bench.rounds}회 측정한 중앙값입니다. 키 생성과 파일 읽기·쓰기를 제외하고 서명 포맷 처리를 포함했습니다.</p></div>
 <div class="card"><div class="cardtop"><h2>서명 크기 및 처리 시간</h2><small>cryptography ${bench.cryptography} · ${bench.openssl}</small></div>
 ${table(['검증 정책','서명값 합계','JSON 크기','서명 시간','검증 시간','검증 결과'],bench.results.map((r,i)=>`<tr><td><b>${policies[i]}</b></td><td>${fmt(r.signature_bytes)} B</td><td>${fmt(r.envelope_bytes)} B</td><td>${r.sign_ms.toFixed(4)} ms</td><td>${r.verify_ms.toFixed(4)} ms</td><td>${badge(r.verified?'통과':'실패',r.verified?'good':'bad')}</td></tr>`).join(''))}
 <div class="section"><div class="note amber"><b>전환 전 확인할 저장 한도</b>기존 열을 4,096바이트로 가정하면 이중 서명 JSON은 ${fmt(bench.results[1].envelope_bytes-4096)}바이트, ML-DSA 전용 JSON은 ${fmt(bench.results[2].envelope_bytes-4096)}바이트 초과합니다. 저장소와 메시지 큐의 실제 제한을 먼저 시험하세요.</div></div></div>
 <div class="grid even"><div class="card pad copy"><h2>검증 시나리오</h2>${Object.entries(bench.checks).map(([k,v])=>`<div class="between" style="margin:12px 0">${({tamper_rejected:'원문 변조 거부',strip_rejected:'필수 서명 제거 거부',wrong_key_rejected:'다른 공개 키 거부',legacy_compatible:'구형 RSA 검증기 호환'})[k]}${badge(v?'통과':'실패',v?'good':'bad')}</div>`).join('')}</div>
 <div class="card pad copy"><h2>운영 전 확인 사항</h2><p>동봉된 키는 시험용입니다. 운영에서는 별도 경로로 공개 키를 신뢰할 수 있게 배포하고, 승인된 키 저장소와 교체 절차를 준비해야 합니다. 서명은 문서 내용을 암호화하지 않습니다.</p><p>이중 서명은 실습용 JSON 형식입니다. 검증에 실패해도 기존 정책으로 자동 복귀하지 않습니다.</p></div></div>
 <div class="card pad copy"><div class="between"><h2>검증 재현</h2>${btn('서명된 예시 원문 저장','original')}</div>
 <p>표는 Python 실행 기록입니다. 브라우저는 서명 연산을 수행하지 않습니다. ZIP을 풀고 프로젝트 폴더에서 동봉한 서명 예시를 검증하세요. 새로 작성한 보고서에는 새 서명이 필요합니다.</p>
 <pre>python migration/verify.py output/handover.md output/signatures/dual.json output/signatures/trust --policy dual</pre>
 <div class="hint mono" style="overflow-wrap:anywhere">SHA-256 &nbsp; ${bench.sha256}</div></div></div>`;
}


function opsView(){
 if(!soc_ops)return '<div class="card pad">실무 운영 데이터가 없습니다. python build.py를 실행하세요.</div>';
 const {waf,rules:sigmaRules,iocs,shift_routine}=soc_ops;
 const subTabs=[['waf','WAF 웹 공격 트리아지'],['sigma','Sigma · SPL · KQL'],['ioc','IoC 디팽 · 긴급 전파'],['sop','교대 루틴 · SOP']];
 const header=`<div class="card pad"><div class="between"><h2>실무 SOC 운영 센터</h2>${badge('MITRE ATT&CK · Sigma · WAF · SOP','info')}</div>
  <p class="hint">현장 보안관제 신입 투입 기준으로 WAF 웹 공격 정·오탐 분석, 상용 SIEM 쿼리(Splunk SPL / Elastic KQL), 디팽 IoC 추출, 교대 표준 운영 절차(SOP)를 통합했습니다.</p>
  <div class="flex" style="margin-top:16px">${subTabs.map(([k,label])=>btn(label,'opsTab',k,opsTab===k?'primary':'')).join('')}</div></div>`;

 if(opsTab==='waf'){
  const s=waf.summary;
  const cards=`<div class="stats">${[
   ['WAF 분석 요청',s.total_requests,'건','db','#3368e4'],
   ['침해 의심 · P1',s.p1_suspected,'건','warn','#df4b57'],
   ['WAF 차단·실패',s.blocked_or_failed,'건','pulse','#7351cf'],
   ['오탐 후보 분리',s.false_positive_candidates,'건','check','#0e9a89']
  ].map(([l,v,u,ic,col])=>`<div class="metric"><div class="between"><label>${l}</label><span class="box" style="background:${col}13;color:${col}">${icon(ic,19)}</span></div><div><strong>${fmt(v)}</strong><span class="small">${u}</span></div></div>`).join('')}</div>`;
  const chainBox=waf.chains.map(c=>`<div class="note amber"><b>연쇄 웹 침해 의심 · ${escapeText(c.client_ip.replace(/\./g,'[.]'))} (${c.mitre.join(', ')})</b>${escapeText(c.summary)}</div>`).join('');
  const verdictCls=v=>v==='침해 의심'?'bad':v==='오탐 가능'?'good':'info';
  return `<div class="stack">${header}${cards}<div class="card"><div class="cardtop"><h2>WAF · Nginx 액세스 로그 1차 트리아지</h2><small>이중 URL 디코딩 · X-Forwarded-For 실 IP · 응답 크기 기준선 비교</small></div>
   <div class="section">${chainBox}</div>
   ${table(['ID','시각','실 IP','규칙 · MITRE','상태 · 응답 크기','1차 판정','디코딩된 요청 및 분석 근거'],waf.findings.map(f=>`<tr>
    <td class="mono">${escapeText(f.id)}</td>
    <td class="num">${clock(f.ts)}</td>
    <td class="mono">${escapeText(f.client_ip.replace(/\./g,'[.]'))}</td>
    <td><b>${escapeText(f.rule)}</b> ${badge(f.mitre,'info')}</td>
    <td class="mono">HTTP ${f.status}<br><span class="small">${fmt(f.bytes)} B (${f.size_ratio}x)</span></td>
    <td>${badge(f.severity,f.severity)} ${badge(f.verdict,verdictCls(f.verdict))}</td>
    <td style="max-width:360px;overflow-wrap:anywhere"><div class="mono" style="font-size:12px;margin-bottom:4px">${escapeText(f.method+' '+f.decoded_uri)}</div><div class="small">${escapeText(f.reason)}</div></td>
   </tr>`).join(''))}</div></div>`;
 }

 if(opsTab==='sigma'){
  const r=sigmaRules[ruleIdx]||sigmaRules[0];
  return `<div class="stack">${header}<div class="card pad"><div class="between"><h2>Detection-as-Code · ${escapeText(r.code)} ${escapeText(r.name)}</h2>${btn('Sigma YAML 저장','dlSigma',ruleIdx)}</div>
   <div class="flex" style="margin-top:12px">${sigmaRules.map((x,i)=>btn(x.code+' · '+x.techniques[0],'ruleIdx',i,ruleIdx===i?'primary':'')).join('')}</div>
   <div class="flex" style="margin-top:14px">${badge(r.severity,r.severity)}${badge(r.tactic,'info')}${r.techniques.map(t=>badge('MITRE '+t,'good')).join('')}<span class="small">SLA · ${escapeText(r.sla)}</span></div></div>
   <div class="grid even"><div class="card pad copy"><h2>Sigma 룰 (${escapeText(r.sigma_file)})</h2><pre>${escapeText(r.sigma_yaml)}</pre></div>
   <div class="card pad copy"><h2>상용 SIEM 대응 쿼리</h2><p><strong>Splunk SPL</strong></p><pre>${escapeText(r.splunk_spl)}</pre><p style="margin-top:12px"><strong>Elastic KQL / EQL</strong></p><pre>${escapeText(r.elastic_kql)}</pre></div></div>
   <div class="card pad copy"><h2>${escapeText(r.code)} 1차 관제 대응 SOP (4단계)</h2>${r.sop_steps.map((st,i)=>`<p><strong>0${i+1}.</strong> &nbsp;${escapeText(st)}</p>`).join('')}</div></div>`;
 }

 if(opsTab==='ioc'){
  return `<div class="stack">${header}<div class="card"><div class="cardtop"><h2>추출·디팽(Defang)된 침해지표 (IoC) · ${iocs.indicators.length}건</h2>${btn('IoC JSON 저장','dlIoc')}</div>
   ${table(['우선순위','디팽 IP','대역 구분','출처','규칙 · MITRE','관련 계정·호스트','건수'],iocs.indicators.map(x=>`<tr>
    <td>${badge(x.priority,x.priority)}</td>
    <td class="mono"><b>${escapeText(x.defanged_ip)}</b></td>
    <td>${escapeText(x.scope)}</td>
    <td>${x.sources.map(s=>badge(s,'info')).join(' ')}</td>
    <td>${x.rules.join(', ')}<br><span class="small">${x.mitre.join(', ')}</span></td>
    <td class="small">${escapeText([...x.accounts,...x.hosts].join(', ')||'—')}</td>
    <td class="num">${x.event_count}</td>
   </tr>`).join(''))}</div>
   <div class="grid even"><div class="card pad copy"><div class="between"><h2>긴급 전파 초안 (Slack · 티켓용)</h2>${btn('초안 저장','dlEsc')}</div>
   <pre>${escapeText(iocs.escalation_template)}</pre></div>
   <div class="card pad copy"><h2>오차단 방지 · 차단 전 필수 확인 3원칙</h2>${iocs.pre_block_checks.map((c,i)=>`<p><strong>0${i+1}.</strong> &nbsp;${escapeText(c)}</p>`).join('')}
   <div class="note amber"><b>주의</b>1차 관제 분석자는 오차단으로 인한 서비스 장애를 막기 위해 공용 NAT 여부와 증적 보존을 먼저 확인한 뒤 책임자 승인을 거쳐 차단을 요청합니다.</div></div></div></div>`;
 }

 return `<div class="stack">${header}<div class="grid even">${shift_routine.map(p=>`<div class="card pad copy"><h2>${escapeText(p.phase)}</h2>${p.items.map((it,i)=>`<p><strong>0${i+1}.</strong> &nbsp;${escapeText(it)}</p>`).join('')}</div>`).join('')}
  <div class="card pad copy"><h2>SLA · 에스컬레이션 기준</h2>
   <p><strong>P1 (긴급 · 15분)</strong> &nbsp;MFA 초기화 후 VPN 접속, 반복 실패 후 로그인, WAF 200 OK SQLi·웹쉘 연쇄</p>
   <p><strong>P2 (주의 · 30분)</strong> &nbsp;승인 불일치 관리자 권한 부여, 다계정 실패, WAF 반복 차단 공격</p>
   <p><strong>P3 (참고 · 2시간)</strong> &nbsp;단순 자동화 스캔(403/404), 도움말 검색 오탐 후보 — 주간 룰 튜닝 등록</p>
   <p class="small">전체 표준 운영 절차서는 프로젝트의 playbooks/SOC_PLAYBOOK.md에 수록했습니다.</p></div></div></div>`;
}

const cases=[
 ['01 · 02:14 KST','보안팀이 승인한 변경일까요?','work.jin 계정에 관리자 역할이 추가됐습니다. 변경 승인서의 대상과 시간은 일치합니다. 승인 작업자는 admin.07이지만 실제 변경자는 svc.auto입니다.',
 ['승인 시간에 포함되므로 종결한다.','위임 이력과 배치 로그를 확보하고 IAM 담당자에게 확인한다.','관리자 계정 전부를 즉시 정지한다.'],1,'자동화 위임과 권한 오용 모두 가능합니다. 원본 이벤트와 승인서 버전을 보존하고 위임 주체를 확인합니다. 무분별한 계정 정지는 업무에 영향을 줍니다.'],
 ['02 · 11:25 KST','공용 IP를 어떻게 해석할까요?','동일 주소에서 7명의 VPN 인증이 실패했습니다. 지사 운영팀은 오전에 VPN 설정을 바꿨다고 합니다. 해당 계정 중 한 명의 후속 성공 기록도 보입니다.',
 ['공용 주소 여부, 기기와 사용자, 성공 세션을 각각 확인한다.','설정 변경 공지로 전부 정상 처리한다.','후속 성공 하나를 근거로 7명 모두 침해로 확정한다.'],0,'같은 IP가 같은 사용자를 뜻하지 않습니다. 설정 오류와 계정 오용이 동시에 일어날 수도 있습니다. 실패한 계정별로 후속 활동을 분리해 확인하세요.'],
 ['03 · 교대 5분 전','어떤 내용을 인계할까요?','인증 앱 초기화 12분 뒤 외부 접속이 성공했습니다. 사용자가 연락을 받지 않고 데이터 접근 로그는 도착하지 않았습니다.',
 ['데이터 유출로 단정해 전파한다.','사용자에게 연락이 닿을 때까지 인계를 보류한다.','관측 시각과 근거 ID, 미확인 범위, 담당자와 재보고 시각을 남긴다.'],2,'확정된 사실과 가설을 분리합니다. 필요한 기록을 보존하고 확인이 지연되면 당직 책임자에게 상황을 알립니다.'],
 ['04 · 문서 이관','기존 서명이 유효하면 충분할까요?','신규 접수 경로에 이중 서명이 필수입니다. 전달받은 문서의 RSA 서명은 맞지만 ML-DSA 서명은 누락됐습니다.',
 ['RSA가 유효하므로 통과시킨다.','접수를 거부하고 경로 및 발행 정책을 확인한 뒤 재발행을 요청한다.','문서를 전용 정책으로 바꿔 기존 서명을 건너뛴다.'],1,'검증 기준을 수신자가 고정해야 합니다. 이중 서명 경로의 필수 서명이 없으면 실패로 처리하고, 구형 보관본은 분리된 검증 경로에서 다룹니다.'],
 ['05 · WAF 웹 공격','HTTP 403과 HTTP 200을 어떻게 구분할까요?','외부 IP 203.0.113.94에서 SQL 인젝션 요청 2건이 들어왔습니다. 첫 요청은 403(312 B)으로 차단됐지만 2분 뒤 우회 요청은 200 OK(28,450 B, 정상 평균 1,450 B)로 응답했고 이어서 /uploads/img_thumb.jsp?cmd=id가 200 OK로 호출됐습니다.',
 ['첫 요청이 WAF에서 차단됐으므로 공격이 실패한 것으로 종결한다.','우회 SQLi(200 OK·응답 바이트 급증)와 웹쉘 호출을 P1 연쇄 침해 의심으로 묶어 증적 보존 후 즉시 2차 분석·CERT에 전파한다.','웹 서버를 즉시 재부팅하고 업로드 파일을 바로 삭제한다.'],1,'WAF 403 차단 뒤에 이어진 200 OK 응답 크기 급증과 업로드 경로 실행 파일 호출은 전형적인 우회 침투 연쇄입니다. 서버 재부팅이나 파일 즉시 삭제는 포렌식 증적을 훼손하므로 로그·해시 보존 후 승인된 격리 절차를 따릅니다.'],
 ['06 · 오차단 방지','긴급 차단 요청 전에 무엇을 먼저 확인할까요?','다계정 인증 실패 경보(R02)가 발생한 IP를 방화벽에서 즉시 영구 차단하려 합니다. 아직 자산 대장 조회와 후속 성공 여부 확인은 하지 않았습니다.',
 ['공용 NAT·지사 출구·협력사 IP 여부와 동일 IP 성공 세션을 먼저 확인하고, 증적 보존 후 승인 절차를 거쳐 차단을 요청한다.','경보가 떴으므로 확인 없이 방화벽에서 즉시 영구 차단한다.','정상일 가능성이 있으므로 기록 없이 경보를 닫는다.'],0,'공용 NAT나 협력사 고정 IP를 무작정 차단하면 대규모 업무 마비(오차단 장애)가 발생합니다. 실무에서는 공용 IP 확인 → 증적 보존 → 승인 기반 차단 3원칙을 반드시 지킵니다.']
];
function practice(){
 const i=Math.min(answers.length,cases.length-1),end=answers.length===cases.length;
 return `<div class="stack"><div class="card pad copy"><div class="between"><h2>처음 보는 상황에서 판단하기</h2>${badge(`${answers.length} / ${cases.length}`,'info')}</div><p>대시보드와 별개로 만든 모의 질문입니다. 먼저 선택 이유를 소리 내어 설명하고 답을 골라 보세요. 선택한 뒤에 해설이 열립니다.</p></div>
 ${cases.slice(0,i+1).map(([n,t,body,opts,correct,explain],j)=>`<div class="card pad copy" id="exercise${j}"><div class="over">${n}</div><h2>${t}</h2><p>${body}</p>
 ${opts.map((o,k)=>`<button class="option ${j<answers.length?(correct===k?'correct':answers[j]===k?'missed':''):''}" data-act="answer" data-value="${k}" ${j<answers.length?'disabled':''}>${k+1}. ${o}</button>`).join('')}
 ${j<answers.length?`<div class="note" style="margin-top:15px"><b>${answers[j]===correct?'정답입니다.':'권장 선택은 '+(correct+1)+'번입니다.'}</b>${explain}</div>`:''}</div>`).join('')}
 ${end?`<div class="card pad between"><h2>${answers.filter((v,j)=>v===cases[j][4]).length} / ${cases.length} 정답</h2>${btn('다시 풀기','retry','','primary')}</div>`:''}</div>`;
}
function render(){
 nav();
 $('page').innerHTML=({home:dashboard,search:explorer,report:handover,rules:rulesView,sql:sqlView,ops:opsView,key:cryptoView,learn:practice})[page]();
 if(page==='home')$('plot').innerHTML=plot();
}
function switchTo(key){page=key; render(); window.scrollTo(0,0);}
function persist(){
 try{localStorage.setItem(storageKey,JSON.stringify(records));writable=true;}catch{writable=false;}
}
function save(id){
 const status=$('verdict').value,note=$('note').value.trim(),owner=$('owner').value.trim(),next=$('next').value.trim();
 if(status!=='미검토'&&!note){$('note').focus();toast('판단 근거를 기록하세요.');return;}
 if(status==='상위 보고'&&(!owner||!next)){(!owner?$('owner'):$('next')).focus();toast('담당과 다음 조치를 입력하세요.');return;}
 records[id]={status,note,owner,next};persist();render();
 toast(writable?'인수인계 목록에 저장했습니다.':'브라우저 저장이 제한됩니다. 창을 닫기 전에 보고서를 저장하세요.');
 return true;
}
function dirty(){
 if(page!=='home'||!$('note')||!selected)return false;
 const r=records[selected]||{status:'미검토'};
 return ['note','owner','next'].some(k=>$(k).value!==(r[k]||''))||$('verdict').value!==r.status;
}
window.addEventListener('beforeunload',e=>{if(dirty()){e.preventDefault();e.returnValue='';}});
let pending=null;
function handle(act,v,skip=false){
 if($('modal').open)$('modal').close();
 if(!skip&&dirty()&&['nav','export','pivot','filter','alert','related','status','clear','printForm'].includes(act)){
  pending=[act,v];
  modal('저장하지 않은 검토 기록',`<p class="copy" style="margin:16px 0">작성 중인 내용을 인수인계에 반영하려면 먼저 저장하세요.</p><div class="flex">${btn('저장 후 계속','commit','','primary')}${btn('변경 버리기','discard')}${btn('취소','close')}</div>`);
  return;
 }
 switch(act){
  case 'printForm':
   if(!records[v]?.note||records[v]?.status==='미검토'){toast('근거를 쓰고 검토 상태를 선택해 저장하세요.');break;}
   modal('사건 분석서 인쇄',`<p class="copy" style="margin:14px 0">저장된 판단과 근거를 한 장으로 정리합니다. 인쇄 대상에서 PDF로 저장을 선택할 수 있습니다.</p><div class="formrow"><input id="author" maxlength="22" placeholder="이름 (선택)" aria-label="분석자 이름">${btn('인쇄 미리보기','printCase',v,'primary')}</div>`);break;
  case 'printCase':printCase(v);break;
  case 'commit':if(save(selected))handle(...pending,true);break;
  case 'discard':render();handle(...pending,true);break;
  case 'status':statusFilter=v;render();break;
  case 'nav': switchTo(v);break;
  case 'export':exportReport();break;
  case 'original':download('handover.md',data.report,'text/markdown');break;
  case 'example':modal('인수인계 작성 예시',`<pre>${escapeText(data.report)}</pre>`);break;
  case 'save':save(v);break;
  case 'reset':modal('실습 기록 초기화',`<p class="copy" style="margin:15px 0">이 브라우저에서 작성한 판정과 메모, 연습 답안을 지웁니다. 원본 로그와 예시 보고서는 유지됩니다.</p><div class="flex">${btn('취소','close')}${btn('기록 지우기','confirmReset','','primary')}</div>`);break;
  case 'confirmReset':records={};answers=[];persist();filter='전체';statusFilter='';render();toast(writable?'실습 기록을 초기화했습니다.':'브라우저 저장소에 접근할 수 없습니다.');break;
  case 'clear':filter='전체';statusFilter='';render();break;
  case 'filter':filter=v;render();break;
  case 'alert':
  case 'related':
   if(act==='related'){filter='전체';statusFilter='';page='home';}
   selected=v;render();
   if(innerWidth<=920)$('detail').scrollIntoView({block:'start'});
   else if(act==='related')$('work').scrollIntoView({block:'start'});
   break;
  case 'pivot':
  case 'clearsearch':search=act==='pivot'?v:'';source='';action='';offset=0;switchTo('search');break;
  case 'raw':raw(v);break;
  case 'prev':
  case 'next':offset+=act==='next'?1:-1;$('results').innerHTML=searchResults();break;
  case 'jsonl':if(matches().length)download('events.jsonl',matches().map(e=>JSON.stringify(e)).join('\n')+'\n','application/x-ndjson');else toast('결과가 없습니다.');break;
  case 'sql':qIndex=Number(v);render();break;
  case 'opsTab':opsTab=v;render();break;
  case 'ruleIdx':ruleIdx=Number(v);render();break;
  case 'dlSigma':{const r=soc_ops.rules[Number(v)];if(r)download(r.sigma_file,r.sigma_yaml+'\n','text/yaml');break;}
  case 'dlIoc':if(soc_ops)download('ioc-report.json',JSON.stringify(soc_ops.iocs,null,2)+'\n','application/json');break;
  case 'dlEsc':if(soc_ops)download('p1-escalation.txt',soc_ops.iocs.escalation_template+'\n','text/plain');break;
  case 'sqlfile':download('queries.sql',data.queries.map(q=>q.sql).join('\n\n'));break;
  case 'answer':if(answers.length<cases.length)answers.push(Number(v)); render();$('exercise'+(answers.length-1)).scrollIntoView({block:'start'});break;
  case 'retry':answers=[];switchTo('learn');break;
 }
}
document.addEventListener('click',ev=>{
 const b=ev.target.closest('[data-act]');
 if(b&&!b.disabled)handle(b.dataset.act,b.dataset.value);
});
document.addEventListener('keydown',ev=>{
 if(ev.target.matches('tr[data-act]')&&['Enter',' '].includes(ev.key)){ev.preventDefault();ev.target.click();}
});
document.addEventListener('input',ev=>{
 if(ev.target.id==='query'){search=ev.target.value;offset=0;$('results').innerHTML=searchResults();}
});
document.addEventListener('change',ev=>{
 if(ev.target.id==='statusFilter'){const value=ev.target.value;ev.target.value=statusFilter;handle('status',value);}
 if(['source','action'].includes(ev.target.id)){
  source=$('source').value;action=$('action').value;offset=0;$('results').innerHTML=searchResults();
 }
});
window.addEventListener('resize',()=>{if($('plot'))$('plot').innerHTML=plot();});
render();
