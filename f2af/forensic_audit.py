"""Blind anomaly examination: reads only image bytes, never experiment ground truth."""
from .metadata_examination import examine
from .parser.image import F2FSImage
from .parser.layout import nat_entry, u32


def audit(path, mode='full'):
    report=examine(path,mode='full' if mode=='full' else 'single')
    findings=[]
    if report['state']:
        try:
            with F2FSImage(path) as image:
                s=image.state
                if image.sha256 != report['image']['sha256_after']:
                    raise ValueError('Image changed between structural and carrier examination')
                for index in range(min(64,s.sb.segment_count_nat//2*512)):
                    address=s.nat_location(index);raw=image.block(address)
                    for j in range(455):
                        nid=index*455+j; e=nat_entry(raw,j*9)
                        if nid>=3 and nid not in s.nat_journal and e['block']==0 and e['ino']:
                            findings.append({'code':'NAT_NULL_RESIDUE','offset':address*4096+j*9+1,'length':4})
                    if raw[4095]: findings.append({'code':'NAT_TAIL_NONZERO','offset':address*4096+4095,'length':1})
                for index in range(min(64,s.sb.segment_count_sit//2*512)):
                    at=s.sit_location(index)*4096+4070
                    if any(image.read(at,26)): findings.append({'code':'SIT_TAIL_NONZERO','offset':at,'length':26})
                for c in s.candidates:
                    if c.get('kind')=='checkpoint' and not c['valid']:
                        findings.append({'code':'CHECKPOINT_COPY_INVALID','offset':c['address']*4096,'length':4096})
                cp=s.checkpoint
                if cp['flags'] & 2:
                    for b in range(cp['address']+1+s.sb.cp_payload,cp['address']+cp['start_sum']):
                        raw=image.block(b);n=u32(raw,4088)
                        if any(raw[n*4:4080]): findings.append({'code':'ORPHAN_UNUSED_NONZERO','offset':b*4096+n*4,'length':4080-n*4})
                if image.sha256 != report['image']['sha256_before'] or not image.stat_unchanged():
                    raise ValueError('Image changed during carrier examination')
        except (OSError,ValueError) as e:
            report['issues'].append({'code':'CARRIER_EXAMINATION_INCOMPLETE','severity':'incomplete','message':str(e),'sources':[]})
            report['status']='indeterminate'
    report['carrier_findings']=findings
    report['carrier_scope']={'nat_blocks_max':64,'sit_blocks_max':64,'segment_intent_detection':False}
    report['decision']='INCONCLUSIVE'
    if report['image'].get('unchanged'):
        if findings or report['status']=='inconsistent': report['decision']='ANOMALOUS'
        elif report['status']=='consistent_within_scope': report['decision']='NO_ANOMALY_WITHIN_SCOPE'
    if any(x['code']=='CARRIER_EXAMINATION_INCOMPLETE' for x in report['issues']): report['decision']='INCONCLUSIVE'
    report['decision_meaning']='Anomaly is not proof of malicious intent; absence is not proof of historical authenticity.'
    return report

