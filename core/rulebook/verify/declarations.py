"""Kept for the author's program, which imports the declaration parser from here; the parser now
lives in `rulebook.declarations`."""

from ..declarations import Declaration, DeclarationError, declarations, declared_external

__all__ = ["Declaration", "DeclarationError", "declarations", "declared_external"]
