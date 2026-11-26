"""Select bounded transactional carriers for native F2FS; retain mock fixtures."""
from __future__ import annotations

from typing import Any

from .evidence_transaction import TransactionalTechnique
from .registry import get_registry

_NATIVE_CLASSES: dict[str, type] = {}


def is_native(image: Any) -> bool:
    """Native geometry requests strict parsing; a parse failure never falls back."""
    return getattr(getattr(image, 'sb', None), 'log_blocks_per_seg', None) == 9


def make_technique(image: Any, technique_class: Any, seed: int = 0) -> Any:
    if not is_native(image):
        return technique_class(image, seed=seed)
    key = next((k for k, cls in get_registry().items() if cls is technique_class), None)
    if key is None:
        raise ValueError('Native carrier requires a registered technique class')
    if key not in _NATIVE_CLASSES:
        # Public capacity convention includes the four-byte frame, as in E1/E3.
        _NATIVE_CLASSES[key] = type(
            'Native' + technique_class.__name__, (TransactionalTechnique,),
            {'key': key, 'name': technique_class.name, 'region': technique_class.region,
             'capacity': lambda self: self.plan().raw_capacity},
        )
    return _NATIVE_CLASSES[key](image, seed=seed)
