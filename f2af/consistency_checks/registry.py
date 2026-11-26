"""Ablations remove corroboration, never correct checkpoint/state resolution.

These are implemented check groups, not interchangeable independent votes.
"""

MANDATORY = ("bounded-read", "superblock-selection", "checkpoint-selection", "journals", "decode")
GROUPS = {
    "local": {"requires": ["decode"], "role": "Field ranges, addresses, available checksums and SIT counts"},
    "cross-structure": {"requires": ["local", "journals"], "role": "NAT/SIT/footer/summary/owner corroboration"},
    "directory": {"requires": ["cross-structure"], "role": "Active directory slots, target identity and type"},
}
MODES = {
    "single": ("local",),
    "no-directory": ("local", "cross-structure"),
    "full": ("local", "cross-structure", "directory"),
}


def plan(mode):
    if mode not in MODES:
        raise ValueError("Unknown examination mode.")
    return {
        "mandatory": list(MANDATORY),
        "enabled_groups": list(MODES[mode]),
        "disabled_groups": [g for g in GROUPS if g not in MODES[mode]],
        "dependencies": {g: GROUPS[g] for g in MODES[mode]},
        "interpretation": "Shared evidence dependencies preclude treating checks as independent confirmations.",
    }
