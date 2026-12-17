"""Small, opt-in plugin registry based on Python package entry points."""
from __future__ import annotations

from importlib.metadata import entry_points
from typing import Protocol, Any


class InclusionGuardPlugin(Protocol):
    name: str
    version: str
    def on_event(self, event: dict[str, Any]) -> None: ...


class PluginManager:
    GROUP = "inclusionguard.plugins"

    def __init__(self):
        self._plugins = {}

    def register(self, plugin: InclusionGuardPlugin) -> None:
        name = str(getattr(plugin, "name", "")).strip()
        if not name or not callable(getattr(plugin, "on_event", None)):
            raise ValueError("Plugin must expose a non-empty name and callable on_event(event).")
        if name in self._plugins:
            raise ValueError(f"Plugin already registered: {name}")
        self._plugins[name] = plugin

    def discover(self):
        candidates = entry_points()
        selected = candidates.select(group=self.GROUP) if hasattr(candidates, "select") else candidates.get(self.GROUP, [])
        discovered = []
        for entry in selected:
            discovered.append({"name": entry.name, "value": entry.value})
        return discovered

    def load(self, names: list[str] | None = None) -> list[str]:
        """Load only explicitly named entry points; loading executes trusted Python code."""
        allowed = set(names or [])
        if not allowed:
            return []
        candidates = entry_points()
        selected = candidates.select(group=self.GROUP) if hasattr(candidates, "select") else candidates.get(self.GROUP, [])
        available = {entry.name: entry for entry in selected}
        unknown = sorted(allowed - set(available))
        if unknown:
            raise ValueError("Unknown InclusionGuard plugin(s): " + ", ".join(unknown))
        loaded = []
        for name in sorted(allowed):
            plugin = available[name].load()()
            self.register(plugin)
            loaded.append(name)
        return loaded

    def emit(self, event: dict[str, Any]) -> list[str]:
        failures = []
        safe_event = {key: value for key, value in event.items()
                      if key not in {"body", "response_body", "cookies", "authorization", "headers"}}
        for name, plugin in tuple(self._plugins.items()):
            try:
                plugin.on_event(dict(safe_event))
            except Exception:
                failures.append(name)
        return failures

    def names(self):
        return tuple(sorted(self._plugins))
