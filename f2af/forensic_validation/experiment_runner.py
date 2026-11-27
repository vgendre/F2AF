"""Native regular-file experiments with traceable ground truth and a work deadline."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import random
import re
import shutil
import struct
import subprocess
import sys
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from ..crypto.engine import decrypt, encrypt
from ..forensic_audit import audit
from ..parser.image import F2FSImage
from ..parser.layout import crc32
from ..techniques import get_registry

ORIGINAL_SHA='2948a3f93fe8722a9ebbb2750e27f67ae87bef998bc07111ab0fb00f5c26bb52'
METHODS=['Original F2AF 1.1.1 D2','F2AF 1.2 local-field ablation','F2AF 1.2 state-aware']
CASES=['clean','nat','checkpoint','sit','orphan','nodesl','segment','benign_residual','coherent_timestamp','invalid_nanoseconds','nat_owner_mismatch','sit_allocation_mismatch','truncated_acquisition']
FIELDS={'i_mode':'mode','i_uid':'uid','i_gid':'gid','i_links':'links','i_size':'size_bytes','i_blocks':'blocks_raw','i_atime':'atime_s','i_atime_nsec':'atime_ns','i_ctime':'ctime_s','i_ctime_nsec':'ctime_ns','i_mtime':'mtime_s','i_mtime_nsec':'mtime_ns'}
PROFILES=[('basic',[]),('extra',['extra_attr','inode_crtime']),('checksummed',['extra_attr','inode_checksum','sb_checksum','inode_crtime'])]

def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        while b:=f.read(1024*1024):h.update(b)
    return h.hexdigest()
def save(path,data):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_name(path.name+'.tmp');tmp.write_text(json.dumps(data,indent=2,default=str)+'\n');os.replace(tmp,path)

class Budget:
    def __init__(self,seconds):self.start=time.monotonic();self.deadline=self.start+seconds
    def remaining(self):return self.deadline-time.monotonic()
    def check(self):
        if self.remaining()<=0:raise TimeoutError('Work deadline reached; unexecuted cases are not results')
    def command(self,args,cwd,log,limit=30,env=None,input_text='n\n'):
        self.check()
        try:
            p=subprocess.run([str(x) for x in args],cwd=cwd,capture_output=True,text=True,env=env,input=input_text,timeout=max(.1,min(limit,self.remaining())))
            Path(log).write_text(p.stdout+p.stderr);return p.returncode,p.stdout+p.stderr
        except subprocess.TimeoutExpired as e:
            Path(log).write_text('TIMEOUT\n'+str(e));raise

def tool_path(name,bin_dir):
    value=str(Path(bin_dir)/name) if bin_dir else shutil.which(name)
    if not value or not Path(value).is_file():raise RuntimeError('Install f2fs-tools; missing '+name)
    return str(Path(value).absolute()) # dump/sload use argv[0], preserve their symlink names

def baseline_source(out, archive_path=None):
    candidate = archive_path or os.environ.get('F2AF_BASELINE_ARCHIVE')
    if candidate:
        archive = Path(candidate)
        if not archive.exists() or sha(archive) != ORIGINAL_SHA:
            raise RuntimeError('Original baseline archive identity mismatch')
    else:
        root = Path(__file__).resolve().parents[1]
        archive = root / 'reference/F2AF_original_1_1_1.zip'
        if not archive.exists():
            return None
        if sha(archive) != ORIGINAL_SHA:
            raise RuntimeError('Original baseline archive identity mismatch')
    dest=out/'baseline_source';dest.mkdir()
    with zipfile.ZipFile(archive) as z:
        for i in z.infolist():
            p=Path(i.filename)
            if p.is_absolute() or '..' in p.parts or ((i.external_attr>>16)&0o170000)==0o120000:raise ValueError('Unsafe original archive member')
        z.extractall(dest)
    return next(dest.rglob('pyproject.toml')).parent

LEGACY="""import json,sys
from f2af.parser.image import F2FSImage
from f2af.analysis.detector import F2FSStructuralConsistencyDetector,aggregate_verdict
with F2FSImage(sys.argv[1]) as image:
 results=F2FSStructuralConsistencyDetector(image).scan_all()
 verdict,confidence=aggregate_verdict(results)
 print(json.dumps({'decision':verdict.value,'regions':[r.to_dict() for r in results]}))
"""

def legacy_audit(path,source,budget,log):
    env=os.environ.copy();env['PYTHONPATH']=str(source)+os.pathsep+env.get('PYTHONPATH','')
    start=time.monotonic();rc,text=budget.command([sys.executable,'-c',LEGACY,path],source,log,20,env)
    try:r=json.loads(text.strip().splitlines()[-1]) if rc==0 else {}
    except (ValueError,IndexError):r={}
    d=r.get('decision','INCONCLUSIVE').upper()
    d='NO_ANOMALY_WITHIN_SCOPE' if d=='CLEAN' else d
    if d not in ('ANOMALOUS','NO_ANOMALY_WITHIN_SCOPE'):d='INCONCLUSIVE'
    return {'method':METHODS[0],'decision':d,'elapsed_seconds':time.monotonic()-start,'exit_code':rc,'raw':r}

def native_truth(path,tools,budget,work,logs,label):
    work.mkdir(parents=True,exist_ok=True)
    rc,_=budget.command([tools['dump.f2fs'],'-n','0~-1',path],work,logs/(label+'_nat.txt'))
    if rc or not (work/'dump_nat').exists():raise RuntimeError('Native NAT dump unavailable')
    truth=[]
    for m in re.finditer(r'nid:\s*(\d+)\s+ino:\s*(\d+).*?blkaddr:\s*(\d+)',(work/'dump_nat').read_text()):
        nid,ino,block=map(int,m.groups())
        if nid!=ino or nid<3:continue
        rc,text=budget.command([tools['dump.f2fs'],'-i',f'0x{nid:x}',path],work,logs/(label+f'_inode_{nid}.txt'),input_text='n\n')
        if rc:raise RuntimeError('Native inode dump failed')
        fields={}
        for original,key in FIELDS.items():
            match=re.search(r'^'+re.escape(original)+r'\s+\[0x\s*([0-9a-fA-F]+)\s*[:\]]',text,re.M)
            if not match:raise RuntimeError('Missing native field: '+original)
            fields[key]=int(match.group(1),16)
        truth.append({'nid':nid,'block':block,'fields':fields})
    if not truth:raise RuntimeError('Native tool enumerated no inode ground truth')
    return truth

def agreement(report,truth):
    records={r['nid']:r for r in report.get('records',[])};matched=0;total=0;missing=0
    for ref in truth:
        r=records.get(ref['nid']);fields=dict(r) if r else {}
        if r:
            for k,v in r['timestamps'].items():
                if v:fields[k+'_s']=v['seconds'];fields[k+'_ns']=v['nanoseconds']
        for k,v in ref['fields'].items():
            total+=1;matched+=fields.get(k)==v;missing+=k not in fields
    return {'matched':matched,'total':total,'unavailable':missing,'rate':matched/total if total else None,
            'meaning':'Pre-mutation reference-field agreement; changed and unavailable fields are separate from parser correctness on clean images.'}

def changed_ranges(before,after,allowed):
    ranges=[];changed=0;unplanned=0;offset=0
    with Path(before).open('rb') as a,Path(after).open('rb') as b:
        while x:=a.read(1024*1024):
            y=b.read(len(x));common=min(len(x),len(y))
            indices=np.flatnonzero(np.frombuffer(x[:common],dtype=np.uint8)!=np.frombuffer(y[:common],dtype=np.uint8))
            if len(indices):
                starts=indices[np.r_[True,np.diff(indices)>1]];ends=indices[np.r_[np.diff(indices)>1,True]]+1
                for left,right in zip(starts,ends):
                    lo,hi=offset+int(left),offset+int(right);ranges.append([lo,hi-lo]);changed+=hi-lo
                    covered=sum(max(0,min(hi,at+n)-max(lo,at)) for at,n in allowed)
                    unplanned+=max(0,hi-lo-covered)
            if common<len(x):
                lo=offset+common;n=Path(before).stat().st_size-lo;ranges.append([lo,n]);changed+=n
                unplanned+=max(0,n-sum(max(0,min(lo+n,at+k)-max(lo,at)) for at,k in allowed));break
            offset+=len(x)
    return {'changed_ranges':ranges,'changed_bytes':changed,'unplanned_changed_bytes':unplanned}

def special_mutation(path,scenario,truth):
    with F2FSImage(path,writable=True,lab_copy=True) as image:
        s=image.state;entry=next((r for r in truth if r['nid']!=3),truth[0]);block=entry['block'];nid=entry['nid']
        if scenario in ('coherent_timestamp','invalid_nanoseconds'):
            raw=bytearray(image.block(block));allowed=[]
            at=48 if scenario=='coherent_timestamp' else 64
            data=struct.pack('<q',entry['fields']['mtime_s']-86400) if at==48 else struct.pack('<I',1000000001)
            raw[at:at+len(data)]=data;allowed.append((block*4096+at,len(data)))
            if s.sb.feature&32:
                seed=crc32(bytes.fromhex(s.sb.uuid),0xffffffff);seed=crc32(raw[4076:4080],seed);seed=crc32(raw[68:72],seed)
                struct.pack_into('<I',raw,368,crc32(raw[:368]+bytes(4)+raw[372:],seed));allowed.append((block*4096+368,4))
            image.write_block(block,raw)
        elif scenario=='benign_residual':
            from ..techniques.carrier_validation import nat_records
            _,_,at=next(x for x in nat_records(image) if x[0] not in s.nat_journal and x[1]['block']==0)
            image.write_bytes(at+1,struct.pack('<I',17));allowed=[(at+1,4)]
        elif scenario=='nat_owner_mismatch':
            if nid in s.nat_journal:at=s.nat_journal[nid]['source']['offset']+1
            else:at=s.nat_location(nid//455)*4096+(nid%455)*9+1
            image.write_bytes(at,struct.pack('<I',nid+37));allowed=[(at,4)]
        elif scenario=='sit_allocation_mismatch':
            seg,bit=divmod(block-s.sb.main_blkaddr,512)
            at=s.sit_journal[seg]['source']['offset'] if seg in s.sit_journal else s.sit_location(seg//55)*4096+(seg%55)*74
            raw=bytearray(image.read(at,74));word=struct.unpack_from('<H',raw)[0]
            if not raw[2+bit//8]&(0x80>>(bit%8)):raise ValueError('Expected allocated inode block')
            raw[2+bit//8]&=~(0x80>>(bit%8));struct.pack_into('<H',raw,0,(word&~1023)|((word&1023)-1))
            image.write_bytes(at,raw);allowed=[(at,74)]
        else:raise ValueError(scenario)
        image.sync();return allowed

def run_study(output,profile='full',bin_dir=None,budget_minutes=55,keep_images=False,baseline_archive=None):
    out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    for d in ['ground_truth','native_logs','examinations','results','working_images','native_workspace','workloads']:(out/d).mkdir()
    started=time.monotonic();budget=Budget(budget_minutes*60);observations=[];failures=[];completed=0;nbase=3 if profile=='smoke' else 12
    protocol={'schema':'f2af-study-1.2','profile':profile,'base_images_planned':nbase,'cases':CASES,'methods':METHODS,
              'seed_start':1729,'payload_bytes':64,'work_budget_seconds':budget_minutes*60,'report_reserve_seconds':300,
              'started_utc':datetime.now(timezone.utc).isoformat(),'notes':'Independent generator seeds, not independent real-world devices. No mounting, GC, reboot or flash persistence experiment.'}
    save(out/'protocol.json',protocol)
    try:
        tools={k:tool_path(k,bin_dir) for k in ['mkfs.f2fs','sload.f2fs','dump.f2fs','fsck.f2fs']}
        source=baseline_source(out,baseline_archive)
        versions={}
        for k,p in tools.items():
            rc,t=budget.command([p,'-V'],out,out/'native_logs'/(k+'_version.txt'))
            versions[k]={'path':p,'sha256':sha(p),'version_output':t.strip(),'returncode':rc}
        code={str(p.relative_to(Path(__file__).parents[1])):sha(p) for p in Path(__file__).parents[1].rglob('*.py')}
        save(out/'environment.json',{'python':sys.version,'platform':platform.platform(),'cpu_count':os.cpu_count(),'tools':versions,'source_sha256':code,'original_archive_sha256':ORIGINAL_SHA if source is not None else None})
        for i in range(nbase):
            budget.check();seed=1729+i;name,features=PROFILES[i%3];bid=f'base_{i:02d}_{name}';rng=random.Random(seed)
            workload=out/'workloads'/bid;workload.mkdir();files=[]
            for j in range(12+i):
                p=workload/f'item_{j:03d}.bin';p.write_bytes(rng.randbytes([31,2048,5000,8193][j%4]));os.utime(p,(1700000000+i,1700000000+i));files.append({'name':p.name,'size':p.stat().st_size,'sha256':sha(p)})
            base=out/'working_images'/(bid+'.img')
            with base.open('xb') as f:f.truncate((64 if i%2==0 else 128)*1024*1024)
            args=[tools['mkfs.f2fs'],'-f','-t','0','-U',str(uuid.uuid5(uuid.NAMESPACE_URL,'f2af-1.2-'+str(seed))),'-l','F2AF12']
            if features:args+=['-O',','.join(features)]
            args.append(str(base));rc,_=budget.command(args,out,out/'native_logs'/(bid+'_mkfs.txt'))
            if rc:raise RuntimeError('mkfs failed: '+bid)
            sargs=[tools['sload.f2fs'],'-f',workload,'-T',str(1700000000+i),base]
            rc,_=budget.command(sargs,out,out/'native_logs'/(bid+'_sload.txt'))
            if rc:raise RuntimeError('sload failed: '+bid)
            before=sha(base);truth=native_truth(base,tools,budget,out/'native_workspace'/bid,out/'native_logs',bid)
            if sha(base)!=before:raise RuntimeError('Native reference extraction changed the base image')
            save(out/'ground_truth'/(bid+'.json'),{'base_id':bid,'seed':seed,'features':features,'base_sha256':before,'files':files,'native_fields':truth,'native_commands':[args,[str(x) for x in sargs]]})
            for scenario in CASES:
                budget.check();cid=bid+'__'+scenario;print(cid,flush=True);path=out/'working_images'/(cid+'.img');shutil.copyfile(base,path)
                label=None if scenario=='truncated_acquisition' else int(scenario not in ('clean','benign_residual'))
                common={'base_id':bid,'case_id':cid,'scenario':scenario,'label':label,'status':'completed'};payload_ok=restored=None;allowed=[];transaction=None
                try:
                    if scenario in get_registry():
                        with F2FSImage(path,writable=True,lab_copy=True,allow_structural_change=True) as im:
                            t=get_registry()[scenario](im);plan=t.plan();blob=rng.randbytes(64);cipher=encrypt(blob,'F2AF-public-laboratory-passphrase')
                            if len(cipher)>plan.payload_capacity:
                                common.update(status='not_applicable',reason='Insufficient eligible carrier bytes',plan=plan.to_dict());observations.append(common)
                                save(out/'ground_truth'/(cid+'.json'),common);completed+=1;continue
                            t.write(cipher);transaction=json.loads(t.manifest_path.read_text());allowed=[(x['offset'],x['length']) for x in transaction['segments']]
                            payload_ok=decrypt(t.read(),'F2AF-public-laboratory-passphrase')==blob
                            save(out/'ground_truth'/(cid+'_transaction.json'),transaction)
                    elif scenario=='truncated_acquisition':
                        allowed=[(6000,path.stat().st_size-6000)]
                        with path.open('r+b') as f:f.truncate(6000)
                    elif scenario!='clean':allowed=special_mutation(path,scenario,truth)
                    change=changed_ranges(base,path,allowed);post=sha(path)
                    save(out/'ground_truth'/(cid+'.json'),{**common,**change,'base_sha256':before,'case_sha256':post,'allowed_ranges':allowed,'control_semantics':'Synthetic nonmalicious residue, not a naturally observed deletion history' if scenario=='benign_residual' else None})
                    results=[]
                    for mode,method in [('full',METHODS[2]),('local',METHODS[1])]:
                        budget.check();t0=time.monotonic();r=audit(path,mode);elapsed=time.monotonic()-t0
                        save(out/'examinations'/(cid+'_'+mode+'.json'),r)
                        results.append({'method':method,'decision':r['decision'],'elapsed_seconds':elapsed,'reference_field_agreement':agreement(r,truth)})
                    if source is not None:
                        old=legacy_audit(path,source,budget,out/'native_logs'/(cid+'_original.txt'))
                    else:
                        old={'method':METHODS[0],'decision':'INCONCLUSIVE','elapsed_seconds':0.0,'exit_code':None,'status':'unavailable','raw':{}}
                    save(out/'examinations'/(cid+'_original.json'),old);results.append({k:v for k,v in old.items() if k!='raw'})
                    rc,fsck=budget.command([tools['fsck.f2fs'],'--dry-run','-f',path],out,out/'native_logs'/(cid+'_fsck.txt'))
                    unchanged=sha(path)==post
                    native={'returncode':rc,'image_unchanged':unchanged,'consistency_pass':rc==0 and '[ASSERT]' not in fsck and '[Fail]' not in fsck}
                    if not unchanged:raise RuntimeError('Examination/native check changed the case image')
                    if transaction:
                        with F2FSImage(path,writable=True,lab_copy=True) as im:get_registry()[scenario](im).clear();restored=im.sha256==before
                    for r in results:observations.append({**common,**r,'payload_recovered':payload_ok,'restoration_verified':restored,**change,'native_fsck':native})
                    completed+=1
                except Exception as e:
                    failures.append({'case_id':cid,'error':str(e)});observations.append({**common,'status':'failed','error':str(e)})
                    save(out/'ground_truth'/(cid+'_failure.json'),failures[-1])
                    if isinstance(e,TimeoutError):raise
                finally:
                    if not keep_images and path.exists():path.unlink()
                    save(out/'results/observations.json',observations)
            if sha(base)!=before:raise RuntimeError('Source base image changed')
            if not keep_images:base.unlink()
    except Exception as e:failures.append({'run_error':str(e)})
    finally:
        save(out/'results/observations.json',observations)
        status={'profile':profile,'completed_plan':not failures and completed==nbase*len(CASES),'planned_cases':nbase*len(CASES),'completed_or_inapplicable_cases':completed,'failures':failures,'work_elapsed_seconds':time.monotonic()-started}
        save(out/'run_status.json',status)
        try:
            from ..forensic_reporting.study_report import build_report
            build_report(out);status['reporting_status']='completed'
        except Exception as e:status.update(reporting_status='failed',reporting_error=str(e),completed_plan=False)
        status.update(total_elapsed_seconds=time.monotonic()-started,within_one_hour=time.monotonic()-started<3600)
        save(out/'run_status.json',status)
        if (out/'baseline_source').exists():shutil.rmtree(out/'baseline_source')
    return status
