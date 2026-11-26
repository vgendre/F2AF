"""Image-specific eligibility and bounded byte ranges for the six F2AF techniques."""
from dataclasses import asdict, dataclass

from ..evidence_io.image import EvidenceError
from ..parser.layout import bit_msb, nat_entry, sit_entry, u32
from ..parser.node import inode


@dataclass
class CarrierPlan:
    technique: str
    ranges: list
    classification: str
    notes: list
    @property
    def raw_capacity(self): return sum(n for _, n in self.ranges)
    @property
    def payload_capacity(self): return max(0, self.raw_capacity - 4)
    def to_dict(self):
        return {**asdict(self), 'raw_capacity': self.raw_capacity, 'payload_capacity': self.payload_capacity,
                'scope': 'First 64 selected NAT/SIT blocks; up to 4096 main segments; offline checkpoint state'}

def nat_records(image, maximum=64):
    s = image.state
    for index in range(min(maximum, s.sb.segment_count_nat // 2 * 512)):
        address = s.nat_location(index); raw = image.block(address)
        for j in range(455):
            nid = index * 455 + j
            if nid < 3: continue
            entry = s.nat_journal.get(nid) or nat_entry(raw, j * 9)
            yield nid, entry, address * 4096 + j * 9

def resolved_sit(image, seg):
    s=image.state
    return s.sit_journal.get(seg) or sit_entry(image.block(s.sit_location(seg // 55)), (seg % 55) * 74)

def plan_carriers(image, key, target_block=None):
    s=image.state; ranges=[]; notes=[]; kind='controlled_carrier_write'
    if key == 'nat':
        for nid, entry, at in nat_records(image):
            if nid not in s.nat_journal and entry['block'] == 0: ranges.append((at+1, 4))
        for index in range(min(64, s.sb.segment_count_nat // 2 * 512)):
            ranges.append((s.nat_location(index)*4096+4095,1))
        notes=['Only NULL_ADDR entries; NEW_ADDR and journal overrides excluded.', 'Nonzero stale inode fields are not proof of hiding.']
    elif key == 'sit':
        for index in range(min(64, s.sb.segment_count_sit // 2 * 512)):
            ranges.append((s.sit_location(index)*4096+4070,26))
        notes=['26-byte tail after 55 complete SIT entries; active entry bytes remain unchanged.']
    elif key == 'checkpoint':
        kind='deliberate_structural_corruption'
        for c in s.candidates:
            if c.get('kind') == 'checkpoint' and c.get('valid') and c.get('pack') != s.checkpoint['pack']:
                ranges=[(c['address']*4096+86,4010)]; break
        notes=['Nonselected checkpoint header bytes are structural data, not guaranteed slack.', 'May invalidate a checkpoint copy; explicit structural-change permission required.']
    elif key == 'orphan':
        cp=s.checkpoint
        if cp['flags'] & 2:
            for block in range(cp['address']+1+s.sb.cp_payload, cp['address']+cp['start_sum']):
                raw=image.block(block); count=u32(raw,4088)
                if count>1020: raise EvidenceError('Invalid orphan entry count')
                if count<1020: ranges.append((block*4096+count*4,(1020-count)*4))
        notes=['Real checkpoint orphan area required; count is at byte 4088.', 'Absence is not applicable, never a zero-success observation.']
    elif key == 'nodesl':
        kind='deliberate_structural_corruption'
        for nid, entry, _ in nat_records(image):
            block=entry['block']
            if target_block is not None and block != target_block: continue
            if not s.sb.main_blkaddr <= block < s.sb.block_count or entry['ino'] != nid: continue
            raw=image.block(block)
            try: rec=inode(raw,s.sb,nid)
            except EvidenceError: continue
            if rec['file_type'] not in ('regular','directory') or rec['inline_flags'] & (2|4): continue
            ranges=[(block*4096+at,4) for at in range(rec['address_start'],rec['address_end'],4) if u32(raw,at)==0]
            if ranges: break
        notes=['Zero address slots are live structural pointer fields, not safe slack.', 'Existing nonzero pointers and extra attributes excluded; explicit permission required.']
    elif key == 'segment':
        current=set(s.checkpoint['node_segments']+s.checkpoint['data_segments'])
        for seg in range(min(4096,s.sb.segment_count_main)):
            if seg in current: continue
            entry=resolved_sit(image,seg)
            if entry['count'] != sum(x.bit_count() for x in entry['map']): continue
            if entry['count'] >= 51: continue
            for bit in range(512):
                if not bit_msb(entry['map'],bit):
                    ranges.append(((s.sb.main_blkaddr+seg*512+bit)*4096,4096)); break
        notes=['Only explicitly invalid SIT blocks in noncurrent low-occupancy segments.', 'Residual bytes may be overwritten on later use; no persistence or intent claim.']
    else: raise ValueError('Unknown technique')
    return CarrierPlan(key,sorted(ranges),kind,notes)

