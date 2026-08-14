"""Controlled module interface (spec §33). Every offensive capability implements
this contract. The base class is enumeration-safe: it defines the lifecycle hooks
but performs no action itself.
"""
from __future__ import annotations

from abc import ABC, abstractmethod


class ControlledModule(ABC):
    name: str = "base"
    capabilities: tuple[str, ...] = ()

    def validate(self, action) -> list[str]:
        """Return a list of validation errors (empty = valid)."""
        errs = []
        if action.capability not in self.capabilities:
            errs.append(f"unknown capability '{action.capability}' for module '{self.name}'")
        if not action.target:
            errs.append("no target specified")
        return errs

    @abstractmethod
    def execute(self, action) -> dict:
        """Perform the enumeration. Return raw observations."""

    @abstractmethod
    def collect(self, action, raw: dict) -> dict:
        """Shape raw observations into structured result + evidence."""

    @abstractmethod
    def verify(self, action, collected: dict) -> tuple[bool, list[dict]]:
        """Independently confirm the observation. Return (verified, evidence)."""

    def cleanup(self, action) -> dict:
        """Undo/clean any side effects. Enumeration has none by default."""
        return {"required": False, "completed": True, "notes": "no side effects"}
