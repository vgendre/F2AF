"""
f2af.techniques.registry
=========================
Plugin registry for F2FS hiding techniques.

This turns the technique set from a hardcoded list into an extensible registry.
Third-party researchers can ship a new hiding surface as a separate package and
register it without modifying f2af, via either:

  1. The ``@register_technique("mykey")`` decorator on a BaseTechnique subclass, or
  2. A setuptools entry point in the ``f2af.techniques`` group::

         [project.entry-points."f2af.techniques"]
         mykey = "my_pkg.my_module:MyTechnique"

Both the package-level ``ALL_TECHNIQUES`` list and the CLI key→class map are
derived from this single registry, so a registered technique is automatically
available to ``f2af hide/reveal/clear/estimate`` and to the E1–E4 pipelines.

Registration order is preserved (built-ins first, then plugins) so that paper
table ordering and the canonical T1–T6 sequence remain stable.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from typing import TypeVar

logger = logging.getLogger(__name__)
TechniqueClass = type
T = TypeVar("T", bound=type)

# Ordered registry: CLI key -> technique class. dict preserves insertion order.
_REGISTRY: dict[str, TechniqueClass] = {}
_PLUGINS_LOADED = False


def register_technique(key: str) -> Callable[[T], T]:
    """
    Decorator registering a BaseTechnique subclass under a CLI key.

    Raises ValueError on a duplicate key so two techniques can never silently
    shadow each other (a correctness hazard for the evaluation pipeline).

    Example
    -------
        @register_technique("mykey")
        class MyTechnique(BaseTechnique):
            ...
    """
    def _decorator(cls: T) -> T:
        register_class(key, cls)
        return cls

    return _decorator


def register_class(key: str, cls: TechniqueClass, *, override: bool = False) -> None:
    """Register ``cls`` under ``key`` (programmatic alternative to the decorator)."""
    if not key or not isinstance(key, str):
        raise ValueError(f"technique key must be a non-empty string, got {key!r}")
    if key in _REGISTRY and not override and _REGISTRY[key] is not cls:
        raise ValueError(
            f"technique key {key!r} already registered to "
            f"{_REGISTRY[key].__name__}; pass override=True to replace it"
        )
    _REGISTRY[key] = cls


def get_registry() -> dict[str, TechniqueClass]:
    """Return a copy of the {key: class} registry, plugins included."""
    _ensure_plugins_loaded()
    return dict(_REGISTRY)


def get_technique(key: str) -> TechniqueClass:
    """Look up a technique class by CLI key, or raise KeyError with valid keys."""
    _ensure_plugins_loaded()
    try:
        return _REGISTRY[key]
    except KeyError:
        valid = ", ".join(sorted(_REGISTRY))
        raise KeyError(f"unknown technique {key!r}; valid keys: {valid}") from None


def all_techniques() -> list[TechniqueClass]:
    """Return all registered technique classes in registration order."""
    _ensure_plugins_loaded()
    return list(_REGISTRY.values())


def iter_techniques() -> Iterator[tuple[str, TechniqueClass]]:
    """Iterate (key, class) pairs in registration order."""
    _ensure_plugins_loaded()
    yield from _REGISTRY.items()


def _ensure_plugins_loaded() -> None:
    """Discover external plugins once, lazily, on first registry access."""
    global _PLUGINS_LOADED
    if _PLUGINS_LOADED:
        return
    _PLUGINS_LOADED = True  # set first so a failing plugin can't loop
    try:
        from importlib.metadata import entry_points
    except ImportError:  # pragma: no cover - importlib.metadata is stdlib >=3.8
        return
    eps = entry_points(group="f2af.techniques")
    for ep in eps:
        try:
            cls = ep.load()
            register_class(ep.name, cls)
            logger.info("Loaded technique plugin %r -> %s", ep.name, cls.__name__)
        except Exception as exc:  # noqa: BLE001 - a bad plugin must not crash f2af
            logger.warning("Failed to load technique plugin %r: %s", ep.name, exc)
