"""Explicit fail-closed legacy boundary for real server-resource handlers."""
from __future__ import annotations

from typing import Any, Mapping, NoReturn

from .models import RequestContext


def reject_single_target_resolution(context: RequestContext, arguments: Mapping[str, Any]) -> NoReturn:
    """Never resolve a caller's arguments into an artificial single target."""
    raise PermissionError('tool.actual_resources_required')
