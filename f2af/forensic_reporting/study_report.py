from __future__ import annotations

import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

from ..forensic_validation.experiment_runner import METHODS

SHORT=['Original D2','Local ablation','F2AF 1.2']
COLORS=['#666666','#D55E00','#0072B2']
def write_json(path,data):Path(path).write_text(json.dumps(data,indent=2)+'\n')
def write_csv(path,rows):
    keys=list(dict.fromkeys(k for r in rows for k in r)) or ['status']
    with Path(path).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=keys);w.writeheader()
        for r in rows:w.writerow({k:json.dumps(v) if isinstance(v,(dict,list)) else v for k,v in r.items()})

def wilson(k,n,z=1.959963984540054):
    if not n:return None,None
    p=k/n;den=1+z*z/n;c=(p+z*z/(2*n))/den;h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/den
    return (0.0 if k==0 else max(0,c-h),1.0 if k==n else min(1,c+h))

def metrics(rows):
    c=Counter()
    for r in rows:
        y=r.get('label');d=r.get('decision')
        if y not in (0,1):continue
        if d=='INCONCLUSIVE':c['UP' if y else 'UN']+=1
        elif d=='ANOMALOUS':c['TP' if y else 'FP']+=1
        elif d=='NO_ANOMALY_WITHIN_SCOPE':c['FN' if y else 'TN']+=1
    c={k:c[k] for k in ['TP','FN','FP','TN','UP','UN']};p=c['TP']+c['FN'];n=c['FP']+c['TN'];alln=p+n+c['UP']+c['UN']
    return {**c,'sensitivity':c['TP']/p if p else None,'false_positive_rate':c['FP']/n if n else None,
            'conclusive_coverage':(p+n)/alln if alln else None,
            'sensitivity_bounds':[c['TP']/(p+c['UP']),(c['TP']+c['UP'])/(p+c['UP'])] if p+c['UP'] else [None,None],
            'false_positive_bounds':[c['FP']/(n+c['UN']),(c['FP']+c['UN'])/(n+c['UN'])] if n+c['UN'] else [None,None]}

def cluster_interval(rows,key):
    groups=defaultdict(list)
    for r in rows:groups[r['base_id']].append(r)
    bases=sorted(groups)
    if len(bases)<2:return [None,None]
    rng=np.random.default_rng(2971);values=[]
    for _ in range(2000):
        sample=[r for b in rng.choice(bases,len(bases),replace=True) for r in groups[b]];v=metrics(sample)[key]
        if v is not None:values.append(v)
    return np.quantile(values,[.025,.975]).tolist() if values else [None,None]

def paired_effect(rows,a,b):
    pairs=defaultdict(dict)
    for r in rows:
        if r.get('label')==1 and r['decision']!='INCONCLUSIVE':pairs[(r['base_id'],r['scenario'])][r['method']]=int(r['decision']=='ANOMALOUS')
    groups=defaultdict(list)
    for (bid,_),m in pairs.items():
        if a in m and b in m:groups[bid].append(m[a]-m[b])
    values=np.array([np.mean(v) for v in groups.values()]);rng=np.random.default_rng(1907)
    if not len(values):return {'comparison':a+' minus '+b,'difference':None,'ci':[None,None]}
    boot=rng.choice(values,(2000,len(values)),replace=True).mean(axis=1)
    return {'comparison':a+' minus '+b,'difference':float(values.mean()),'ci':np.quantile(boot,[.025,.975]).tolist(),'base_images':len(values)}

def plotting():
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10,'axes.spines.top':False,'axes.spines.right':False,'svg.fonttype':'none','pdf.fonttype':42})
    return plt
def figure_save(fig,path):
    plt=plotting();fig.tight_layout()
    for suffix in ('pdf','svg','png'):fig.savefig(str(path)+'.'+suffix,dpi=300,bbox_inches='tight')
    plt.close(fig)

def build_report(out):
    out=Path(out);rows=json.loads((out/'results/observations.json').read_text());protocol=json.loads((out/'protocol.json').read_text())
    good=[r for r in rows if r.get('status')=='completed' and 'method' in r];figdir=out/'figures';figdir.mkdir(exist_ok=True)
    summary=[]
    for method in METHODS:
        sub=[r for r in good if r['method']==method];m={'method':method,**metrics(sub),'base_images':len({r['base_id'] for r in sub})}
        for k in ['sensitivity','false_positive_rate']:m[k+'_cluster_ci']=cluster_interval(sub,k)
        summary.append(m)
    scenarios=[]
    for scenario in protocol['cases']:
        for method in METHODS:
            sub=[r for r in good if r['scenario']==scenario and r['method']==method];n=sum(r['decision']!='INCONCLUSIVE' for r in sub);k=sum(r['decision']=='ANOMALOUS' for r in sub);lo,hi=wilson(k,n)
            scenarios.append({'scenario':scenario,'method':method,'anomalous':k,'conclusive':n,'inconclusive':len(sub)-n,'rate':k/n if n else None,'wilson_low':lo,'wilson_high':hi})
    operations=[]
    for key in ('nat','checkpoint','sit','orphan','nodesl','segment'):
        sub=[r for r in good if r['method']==METHODS[2] and r['scenario']==key]
        operations.append({'technique':key,'applicable':len(sub),'not_applicable':sum(r['scenario']==key and r['status']=='not_applicable' for r in rows),
                           'payload_recovered':sum(r['payload_recovered'] is True for r in sub),'exact_restoration':sum(r['restoration_verified'] is True for r in sub),
                           'unplanned_changed_bytes':sum(r['unplanned_changed_bytes'] for r in sub),'native_consistency_pass':sum(r['native_fsck']['consistency_pass'] for r in sub)})
    fieldrows=[]
    for r in good:
        if r.get('reference_field_agreement'):fieldrows.append({k:r[k] for k in ('base_id','scenario','method')}|r['reference_field_agreement'])
    runtimes=[]
    for method in METHODS:
        v=[r['elapsed_seconds'] for r in good if r['method']==method]
        runtimes.append({'method':method,'count':len(v),'median_seconds':float(np.median(v)) if v else None,'p95_seconds':float(np.quantile(v,.95)) if v else None})
    counts=Counter()
    for r in rows:
        if r.get('method')==METHODS[2] or 'method' not in r:counts[r['status']]+=1
    result={'methods':summary,'scenarios':scenarios,'operations':operations,'runtime':runtimes,'case_status_counts':dict(counts),
            'paired_effects':[paired_effect(good,METHODS[2],m) for m in METHODS[:2]],
            'uncertainty_note':'Scenario intervals are Wilson intervals. Aggregate intervals resample base-image clusters 2000 times. Identical cluster outcomes can produce collapsed intervals; these are not certainty or population error bounds.'}
    write_json(out/'results/statistics.json',result)
    for name,data in [('observations',rows),('detection_summary',summary),('scenario_rates',scenarios),('operation_outcomes',operations),('metadata_agreement',fieldrows),('runtime_summary',runtimes),('paired_effects',result['paired_effects'])]:write_csv(out/'results'/(name+'.csv'),data)
    if good:
        plt=plotting();targets=[s for s in protocol['cases'] if any(r['scenario']==s and r.get('label')==1 for r in good)]
        fig,ax=plt.subplots(figsize=(9,6))
        for i,m in enumerate(METHODS):
            for j,s in enumerate(targets):
                r=next(x for x in scenarios if x['method']==m and x['scenario']==s)
                if r['rate'] is not None:
                    v=r['rate'];ax.errorbar(v,j+(i-1)*.2,xerr=[[max(0,v-r['wilson_low'])],[max(0,r['wilson_high']-v)]],fmt='o',capsize=3,color=COLORS[i],label=SHORT[i] if j==0 else None)
        ax.set(yticks=range(len(targets)),yticklabels=[x.replace('_',' ') for x in targets],xlim=(-.03,1.03),xlabel='Anomaly detection proportion with 95% Wilson interval');ax.invert_yaxis();ax.grid(axis='x',alpha=.2);ax.legend(fontsize=8,loc='best');figure_save(fig,figdir/'detection_intervals')
        fig,axes=plt.subplots(1,2,figsize=(10,4),sharey=True)
        for ax,s in zip(axes,['clean','benign_residual']):
            for i,m in enumerate(METHODS):
                r=next(x for x in scenarios if x['method']==m and x['scenario']==s)
                if r['rate'] is not None:
                    v=r['rate'];ax.errorbar(i,v,yerr=[[max(0,v-r['wilson_low'])],[max(0,r['wilson_high']-v)]],fmt='o',capsize=4,color=COLORS[i]);ax.text(i,v+.07 if v<.8 else v-.13,f"{r['anomalous']}/{r['conclusive']}",ha='center')
            ax.set(xticks=range(3),xticklabels=SHORT,ylim=(-.05,1.12),title=s.replace('_',' '));ax.tick_params(axis='x',rotation=15);ax.grid(axis='y',alpha=.2)
        axes[0].set_ylabel('False-positive proportion and 95% Wilson interval');figure_save(fig,figdir/'control_false_positives')
        fig,axes=plt.subplots(1,2,figsize=(11,5))
        for i,m in enumerate(METHODS):
            v=sorted(r['elapsed_seconds'] for r in good if r['method']==m)
            if v:axes[0].step(v,np.arange(1,len(v)+1)/len(v),where='post',label=SHORT[i],color=COLORS[i])
        axes[0].set(xlabel='Examination time (seconds)',ylabel='Empirical cumulative proportion');axes[0].legend(fontsize=8);axes[0].grid(alpha=.2)
        labels=[s for s in protocol['cases'] if any(r['scenario']==s for r in fieldrows)]
        for j,s in enumerate(labels):
            v=[r['rate'] for r in fieldrows if r['scenario']==s and r['method']==METHODS[2] and r['rate'] is not None];axes[1].scatter(v,[j]*len(v),s=22,alpha=.5,color=COLORS[2])
        axes[1].set(yticks=range(len(labels)),yticklabels=[s.replace('_',' ') for s in labels],xlim=(-.03,1.03),xlabel='Agreement with pre-mutation native fields');axes[1].invert_yaxis();axes[1].grid(axis='x',alpha=.2);figure_save(fig,figdir/'runtime_and_metadata')
    def pct(v):return 'undefined' if v is None else f'{100*v:.1f}%'
    lines=['# Results generated from this run','',f"Protocol: {protocol['profile']}; planned base images: {protocol['base_images_planned']}. Check run_status.json before using these results. Inapplicable and failed cases are never scored as successful negatives.",'',
           '| Method | TP | FN | FP | TN | UP | UN | Sensitivity | FPR | Coverage |','|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
    for m in summary:lines.append('| '+' | '.join([m['method']]+[str(m[k]) for k in ['TP','FN','FP','TN','UP','UN']]+[pct(m[k]) for k in ['sensitivity','false_positive_rate','conclusive_coverage']])+' |')
    lines+=['','Rates are conditional on conclusive cases. Report unresolved bounds and cluster intervals from statistics.json. The benign-residual control is constructed and cannot estimate naturally occurring residual frequency.','',
            '| Technique | Applicable | Inapplicable | Recovered | Restored | Unplanned bytes | Native consistency pass |','|---|---:|---:|---:|---:|---:|---:|']
    for r in operations:lines.append('| '+' | '.join(str(r[k]) for k in ['technique','applicable','not_applicable','payload_recovered','exact_restoration','unplanned_changed_bytes','native_consistency_pass'])+' |')
    lines+=['','Recovery is transaction-assisted. Native fsck consistency is not authenticity. Exact restoration does not establish semantic safety while the mutation is present.','',
            'Metadata comparison: use clean-case agreement as a parsing check; use mutated-case agreement only as preservation/availability relative to known pre-mutation fields.','',
            'Report coherent timestamp and unallocated-segment misses, control false alarms, orphan non-applicability, failed cases and inconclusive acquisitions. Do not replace extreme outcomes with invented intermediate percentages.','']
    (out/'results/manuscript_results.md').write_text('\n'.join(lines))
    return {'statistics':str(out/'results/statistics.json'),'figures':str(figdir),'completed_method_observations':len(good)}
