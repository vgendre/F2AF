"""
f2af.analysis
=============
Statistical analysis, detection, metadata recovery, and timeline modules.

Exports
-------
statistics : module
    Validated statistical engine (scipy/statsmodels).

detector : module
    Three active detection backends (D1, D2, D3) plus TSK research baseline.
    All inherit BaseDetector(ABC).

metadata_recovery : module
    Scan NAT to recover inode metadata (timestamps, names, sizes).

timeline : module
    Build M/A/C timelines, flag exploratory patterns, export body files.
"""

from . import detector, metadata_recovery, statistics, timeline

__all__ = ["statistics", "detector", "metadata_recovery", "timeline"]
