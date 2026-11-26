"""Reversible mutations with a separate original-byte record; never used by blind examination."""
import hashlib
import json
import os
import struct

from ..jsonio import load_json
from .base import BaseTechnique, frame_payload
from .carrier_validation import plan_carriers


def digest(data): return hashlib.sha256(data).hexdigest()

def atomic_record(path, record):
    temporary=path.with_name(path.name+'.tmp')
    replaced=False
    fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(record,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
        os.replace(temporary,path)
        replaced=True
    finally:
        if not replaced and temporary.exists(): temporary.unlink()

class TransactionalTechnique(BaseTechnique):
    key=''
    def __init__(self,image,seed=0,**kwargs):
        super().__init__(image,seed);self.target_block=kwargs.get('target_block')
    @property
    def manifest_path(self): return self.image.path.with_name(self.image.path.name+'.f2af-'+self.key+'.json')
    def plan(self): return plan_carriers(self.image,self.key,self.target_block)
    def capacity(self): return self.plan().payload_capacity
    def write(self,payload):
        if not self.image.writable or not self.image.lab_copy: raise PermissionError('An explicitly designated writable lab copy is required')
        p=self.plan()
        if p.classification=='deliberate_structural_corruption' and not self.image.allow_structural_change:
            raise PermissionError('Explicit structural-change permission is required')
        data=frame_payload(payload)
        if len(data)>p.raw_capacity: raise ValueError('Payload exceeds applicable carrier capacity')
        if self.manifest_path.exists(): raise FileExistsError('A transaction already exists; use a fresh working copy')
        segments=[];cursor=0
        for at,n in p.ranges:
            chunk=data[cursor:cursor+n]
            if not chunk: break
            segments.append({'offset':at,'length':len(chunk),'original_hex':self.image.read(at,len(chunk)).hex(),'written_sha256':digest(chunk)})
            cursor+=len(chunk)
        record={'schema':'f2af-transaction-1.2','technique':self.key,'status':'prepared','pre_sha256':self.image.sha256,
                'plan':p.to_dict(),'segments':segments,'payload_bytes':len(payload)}
        atomic_record(self.manifest_path,record)
        try:
            cursor=0
            for part in segments:
                n=part['length'];self.image.write_bytes(part['offset'],data[cursor:cursor+n]);cursor+=n
            self.image.sync();record['post_sha256']=self.image.sha256;record['status']='committed'
            atomic_record(self.manifest_path,record)
        except Exception:
            for part in segments: self.image.write_bytes(part['offset'],bytes.fromhex(part['original_hex']))
            self.image.sync();record['status']='rolled_back';atomic_record(self.manifest_path,record)
            raise
        return len(payload)
    def _record(self):
        r=load_json(self.manifest_path)
        if r.get('technique')!=self.key or r.get('status')!='committed': raise ValueError('A committed matching transaction is required')
        previous=0
        for part in r['segments']:
            at,n=part['offset'],part['length']
            if not isinstance(at, int) or isinstance(at, bool) or not isinstance(n, int) or isinstance(n, bool) or n<1 or at<previous or at+n>self.image.available:
                raise ValueError('Invalid or overlapping transaction ranges')
            if len(bytes.fromhex(part['original_hex']))!=n: raise ValueError('Original-byte record length mismatch')
            previous=at+n
        return r
    def read(self):
        r=self._record();chunks=[]
        for p in r['segments']:
            data=self.image.read(p['offset'],p['length'])
            if digest(data)!=p['written_sha256']: raise ValueError('Recorded carrier bytes have changed')
            chunks.append(data)
        blob=b''.join(chunks)
        if len(blob)<4 or struct.unpack_from('<I',blob)[0]!=len(blob)-4: raise ValueError('Invalid frame')
        return blob[4:]
    def clear(self):
        if not self.image.writable or not self.image.lab_copy: raise PermissionError('Writable lab copy required')
        r=self._record()
        # Rehash current bytes even if another process changed the lab copy.
        # Do this before restoring any byte; a cached digest cannot authorize clear.
        self.image.sync()
        if self.image.sha256!=r['post_sha256']: raise ValueError('Image changed after the operation; automatic restoration refused')
        for p in r['segments']: self.image.write_bytes(p['offset'],bytes.fromhex(p['original_hex']))
        self.image.sync()
        if self.image.sha256!=r['pre_sha256']: raise ValueError('Restoration hash mismatch')
        r['status']='restored';atomic_record(self.manifest_path,r)
