"""Opt-in Python entry-point plugin registry."""
from __future__ import annotations

from importlib import metadata
from typing import Any, Callable


class PluginManager:
    GROUP = "inclusionguard.plugins"

    def __init__(self):
        self._plugins: dict[str, Any] = {}

    def register(self, name: str, plugin: Any) -> None:
        if not name or name in self._plugins:
            raise ValueError("Plugin name must be non-empty and unique.")
        self._plugins[name] = plugin

    def discover(self, *, enabled: bool = False) -> list[str]:
        """Load third-party code only after the caller explicitly opts in."""
        if not enabled:
            return sorted(self._plugins)
        points = metadata.entry_points()
        selected = points.select(group=self.GROUP) if hasattr(points, "select") else points.get(self.GROUP, [])
        for point in selected:
            if point.name not in self._plugins:
                self.register(point.name, point.load()())
        return sorted(self._plugins)

    def call_hook(self, hook: str, context: dict) -> list[Any]:
        results = []
        for plugin in self._plugins.values():
            callback: Callable | None = getattr(plugin, hook, None)
            if callable(callback):
                results.append(callback(dict(context)))
        return results
