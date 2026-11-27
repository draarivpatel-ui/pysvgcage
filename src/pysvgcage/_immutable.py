"""Internal helpers for enforcing frozen dataclass field immutability."""
from __future__ import annotations

import dataclasses
import functools
from typing import Any, Type, TypeVar

_T = TypeVar("_T")


def harden_frozen_dataclass(cls: Type[_T]) -> Type[_T]:
    """Block object.__setattr__ writes to declared fields of a frozen dataclass."""

    original_init = cls.__init__
    field_names = tuple(field.name for field in dataclasses.fields(cls))
    for field_name in field_names:
        backing_name = "_pysvgcage_value_" + field_name

        def getter(self: Any, backing_name: str = backing_name) -> Any:
            return object.__getattribute__(self, backing_name)

        def setter(self: Any, value: Any, field_name: str = field_name, backing_name: str = backing_name) -> None:
            try:
                constructing = bool(object.__getattribute__(self, "_pysvgcage_constructing"))
            except AttributeError:
                constructing = False
            if constructing:
                object.__setattr__(self, backing_name, value)
                return
            raise dataclasses.FrozenInstanceError("cannot assign to field " + repr(field_name))

        setattr(cls, field_name, property(getter, setter))

    @functools.wraps(original_init)
    def guarded_init(self: Any, *args: Any, **kwargs: Any) -> None:
        object.__setattr__(self, "_pysvgcage_constructing", True)
        try:
            original_init(self, *args, **kwargs)
        finally:
            object.__setattr__(self, "_pysvgcage_constructing", False)

    cls.__init__ = guarded_init
    return cls
