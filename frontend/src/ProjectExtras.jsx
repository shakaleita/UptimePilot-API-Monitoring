import React, {useEffect, useState} from 'react';

const CONFIG = {
  "title": "Monitor reliability report",
  "description": "Summarise per-monitor successful checks, uptime percentage and average latency.",
  "endpoint": "/api/monitors/{monitor_id}/metrics",
  "auto": false,
  "fields": [
    [
      "monitor_id",
      "Monitor ID",
      "number"
    ]
  ]
};
const API = import.meta.env.VITE_API_URL || 'http://localhost:8000';

function describe(key) {
  return key.replaceAll('_',' ').replace(/\b\w/g, c => c.toUpperCase());
}
function createPath(pattern, fields, allowedQuery) {
  const path = pattern.replace(/\{(\w+)\}/g, (_, key) => {
    if (!String(fields[key] ?? '').trim()) throw new Error(`Please provide ${describe(key)}`);
    return encodeURIComponent(fields[key]);
  });
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(fields)) {
    if (allowedQuery.includes(key) && String(value ?? '').trim()) params.set(key, String(value));
  }
  return path + (params.size ? `?${params}` : '');
}
function Value({value}) {
  if (value === null) return '—';
  if (Array.isArray(value)) return value.length ? <ul className="insight-list">{value.map((item,i)=><li key={i}><Value value={item}/></li>)}</ul> : '—';
  if (typeof value === 'object') return Object.entries(value).map(([key,item],i)=><React.Fragment key={key}>{i ? ' · ' : ''}{describe(key)}: <Value value={item}/></React.Fragment>);
  return String(value);
}
function DataCard({item}) {
  const pairs = Object.entries(item).filter(([key])=>key !== 'body').slice(0, 9);
  return <article className="insight-card"><dl>
    {pairs.map(([key,value])=><React.Fragment key={key}><dt>{describe(key)}</dt><dd><Value value={value}/></dd></React.Fragment>)}
  </dl></article>;
}
function Result({data}) {
  if (data === null) return null;
  if (Array.isArray(data)) return <div className="insight-results">{data.length ? data.slice(0,30).map((item,i)=><DataCard key={item.id??i} item={item}/>) : <p className="insight-empty">No matching records yet.</p>}</div>;
  return <div className="insight-results"><DataCard item={data}/></div>;
}
function FieldSet({fields, values, update}) {
  return fields.map(([key,label,type])=><label key={key} className="insight-field">{label}
    {type==='textarea' ? <textarea rows="3" value={values[key]||''} onChange={e=>update(key,e.target.value)} /> :
     <input type={type} value={values[key]??''} onChange={e=>update(key,e.target.value)} />}
  </label>);
}
export default function ProjectExtras({request,refresh}) {
  const [filters,setFilters]=useState({});
  const [actionFields,setActionFields]=useState({});
  const [data,setData]=useState(null);
  const [result,setResult]=useState(null);
  const [status,setStatus]=useState('');
  const [loading,setLoading]=useState(false);
  const update=(setter)=>(key,value)=>setter(previous=>({...previous,[key]:value}));
  async function load(e){
    e?.preventDefault(); setLoading(true);setStatus('');
    try {
      const path=createPath(CONFIG.endpoint,filters,CONFIG.fields.map(([key])=>key));
      setData(await request(path));
    } catch(err) {setStatus(`Unable to load: ${err.message}`);} finally {setLoading(false);}
  }
  async function perform(e) {
    e.preventDefault(); setLoading(true);setStatus('');
    try {
      const action=CONFIG.action;
      const body=Object.fromEntries((action.body||[]).map(key=>[key,actionFields[key]]));
      const url=createPath(action.endpoint,actionFields,action.method==='GET'?action.fields.map(([key])=>key):[]);
      const options=action.method==='GET'?{}:{method:action.method,...(action.body.length?{body:JSON.stringify(body)}:{})};
      const response=await request(url,options);
      setResult(response || {status:'Completed'});setStatus('Operation completed.');
      await refresh();
      if (CONFIG.auto) await load();
    } catch(err) {setStatus(`Action failed: ${err.message}`);} finally {setLoading(false);}
  }
  useEffect(()=>{if(CONFIG.auto){load();}},[]);
  return <><section className="panel enhancements" id="insights" aria-label="Advanced project tools">
    <div className="panelhead"><div><span className="eyebrow">ADVANCED TOOLS / VERSION 0.3</span><h2>{CONFIG.title}</h2><p className="insight-description">{CONFIG.description}</p></div><span className="chip">Live API</span></div>
    <form className="insight-form" onSubmit={load}>
      <div className="insight-inputs"><FieldSet fields={CONFIG.fields} values={filters} update={update(setFilters)}/></div>
      <button className="secondary" type="submit" disabled={loading}>{loading?'Loading…':'View report'}</button>
      {CONFIG.export&&<a className="insight-export" href={API+CONFIG.export} download>Download CSV</a>}
    </form>
    <Result data={data}/>
    {CONFIG.action&&<div className="insight-action"><h3>{CONFIG.action.title}</h3><form onSubmit={perform} className="insight-form"><div className="insight-inputs"><FieldSet fields={CONFIG.action.fields} values={actionFields} update={update(setActionFields)}/></div><button className="secondary" disabled={loading} type="submit">{loading?'Working…':'Run action'}</button></form><Result data={result}/></div>}
    {status&&<p role="status" className="insight-status">{status}</p>}
  </section><ReviewedWorkflow request={request}/></>;
}
function ReviewedWorkflow({request}){
 const [id,setId]=useState(''),[data,setData]=useState(null),[busy,setBusy]=useState(false),[status,setStatus]=useState('');
 async function load(){setBusy(true);setData(null);try{if(!Number.isSafeInteger(Number(id))||Number(id)<1)throw Error('Enter a valid monitor ID');setData(await request('/api/monitors/'+Number(id)+'/incidents?limit=500'));setStatus('Loaded recorded observations.');}catch(e){setStatus(e.message)}finally{setBusy(false)}}
 return <section className="panel"><span className="eyebrow">MONITORING / INCIDENTS</span><h2>Observed incident timeline</h2><p>Based on saved checks only. Does not estimate continuous outage duration or trigger network probes.</p><label>Monitor ID<input type="number" min="1" disabled={busy} value={id} onChange={e=>{setId(e.target.value);setData(null)}}/></label><button disabled={busy} onClick={load}>Review incident history</button>{data&&<div><h3>{data.incidents.length} incident sequences · {data.samples} recorded checks</h3>{data.truncated&&<p>Earlier checks excluded from this window.</p>}{data.incidents.map(x=><article className="result" key={x.first_failed_check}><b>{x.open?'Unresolved in recorded checks':'Recovery observed'}</b><p>First observed failure: {x.first_observed_failure}</p><p>Last observed failure: {x.last_observed_failure}</p><p>Failed checks: {x.failed_checks}</p><p>{x.first_observed_recovery?'First observed recovery: '+x.first_observed_recovery:'No subsequent successful check'}</p>{x.left_boundary_unknown&&<small>Incident may have begun before the review window.</small>}</article>)}</div>}<p role="status">{status}</p></section>
}
