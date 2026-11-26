"""f2af.techniques — F2FS anti-forensic technique classes + plugin registry.

Six evaluated techniques (T1–T6) are registered and exported.
"""

from .checkpoint_abuse import CheckpointAbuse
from .nat_manipulation import NATManipulation
from .node_page_slack import NodePageSlack
from .orphan_inode_misuse import OrphanInodeMisuse
from .registry import (
    all_techniques,
    get_registry,
    get_technique,
    register_class,
    register_technique,
)
from .segment_hiding import SegmentHiding
from .sit_slack import SITSlack

_BUILTINS = [
    ("nat",        NATManipulation),
    ("checkpoint", CheckpointAbuse),
    ("sit",        SITSlack),
    ("orphan",     OrphanInodeMisuse),
    ("nodesl",     NodePageSlack),
    ("segment",    SegmentHiding),
]
for _key, _cls in _BUILTINS:
    register_class(_key, _cls, override=True)

ALL_TECHNIQUES = [
    NATManipulation,
    CheckpointAbuse,
    SITSlack,
    OrphanInodeMisuse,
    NodePageSlack,
    SegmentHiding,
]

__all__ = [
    "NATManipulation",
    "CheckpointAbuse",
    "SITSlack",
    "OrphanInodeMisuse",
    "NodePageSlack",
    "SegmentHiding",
    "ALL_TECHNIQUES",
    "register_technique",
    "register_class",
    "get_registry",
    "get_technique",
    "all_techniques",
]
