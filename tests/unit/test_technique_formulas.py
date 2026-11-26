from f2af.techniques import checkpoint_abuse, nat_manipulation
from f2af.techniques.node_page_slack import I_ADDR_COUNT, I_ADDR_MAX_BYTES
from f2af.techniques.orphan_inode_misuse import ORPHAN_ENTRIES_MAX, ORPHAN_ENTRY_SIZE
from f2af.techniques.segment_hiding import BLOCKS_PER_SEGMENT
from f2af.techniques.sit_slack import SIT_SLACK_PER_BLOCK


def test_t1_nat_formula_constants():
    assert nat_manipulation.NAT_ENTRY_SIZE == 9
    assert nat_manipulation.NAT_ENTRIES_PER_BLOCK == 455
    assert nat_manipulation.NAT_BLOCK_SLACK_BYTES == 1
    assert 4 * 10 + 3 * nat_manipulation.NAT_BLOCK_SLACK_BYTES == 43


def test_t2_checkpoint_formula_constants():
    assert checkpoint_abuse.CP_RESERVED_SIZE == 4010
    assert checkpoint_abuse.CP_RESERVED_SIZE - 4 == 4006


def test_t3_sit_formula_constants():
    assert SIT_SLACK_PER_BLOCK == 26
    assert 26 * 512 == 13312


def test_t4_orphan_formula_constants():
    assert ORPHAN_ENTRIES_MAX == 1020
    assert ORPHAN_ENTRY_SIZE == 4
    assert ORPHAN_ENTRY_SIZE * (ORPHAN_ENTRIES_MAX - 0) == 4080


def test_t5_node_page_formula_constants():
    assert I_ADDR_COUNT == 923
    assert I_ADDR_MAX_BYTES == 3692
    assert 4 * (923 - 1) == 3688


def test_t6_segment_formula_constants():
    assert BLOCKS_PER_SEGMENT == 512
    assert 4096 * 24 == 98304
