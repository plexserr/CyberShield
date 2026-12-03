"""
rules/engine.py — CyberShieldAI Phase 2 Detection Engine

Loads rules.yaml, indexes rules by event source for O(1) candidate lookup,
precompiles all regex conditions at load time, and evaluates normalized
event documents (as retrieved from MongoDB) against the rule set.
"""

from __future__ import annotations

import re
import operator
from pathlib import Path
from typing import Any
from collections import defaultdict

import yaml


class RuleLoadError(Exception):
    pass


_COMPARATORS = {
    "gt": operator.gt,
    "gte": operator.ge,
    "lt": operator.lt,
    "lte": operator.le,
}
_VALID_OPERATORS = {
    "equals", "not_equals", "contains", "icontains", "regex", "in", "not_in",
    "gt", "gte", "lt", "lte", "exists", "not_exists",
}


def _get_field(doc: dict, path: str) -> Any:
    """Resolve a dot-path like 'details.name' against an event dict."""
    node = doc
    for part in path.split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return None
    return node


_TEMPLATE_TOKEN = re.compile(r"\{([a-zA-Z0-9_.]+)\}")


class _Condition:
    """A single compiled, ready-to-evaluate rule condition."""

    __slots__ = ("field", "operator", "value", "_regex")

    def __init__(self, field: str, op: str, value: Any):
        if op not in _VALID_OPERATORS:
            raise RuleLoadError(f"Unknown operator '{op}' on field '{field}'")
        if op in {"in", "not_in"} and not isinstance(value, list):
            raise RuleLoadError(f"Operator '{op}' requires a list value on field '{field}'")
        self.field = field
        self.operator = op
        self.value = value
        try:
            self._regex = re.compile(value) if op == "regex" else None
        except (TypeError, re.error) as exc:
            raise RuleLoadError(f"Invalid regex on field '{field}': {exc}") from exc

    def matches(self, event: dict) -> bool:
        field_value = _get_field(event, self.field)

        if self.operator == "exists":
            return field_value is not None
        if self.operator == "not_exists":
            return field_value is None

        # For every other operator, a missing field can never match.
        if field_value is None:
            return False

        if self.operator == "equals":
            return field_value == self.value
        if self.operator == "not_equals":
            return field_value != self.value
        if self.operator == "contains":
            return isinstance(field_value, str) and self.value in field_value
        if self.operator == "icontains":
            return isinstance(field_value, str) and self.value.lower() in field_value.lower()
        if self.operator == "regex":
            return isinstance(field_value, str) and bool(self._regex.search(field_value))
        if self.operator == "in":
            fv = field_value.lower() if isinstance(field_value, str) else field_value
            values = [v.lower() if isinstance(v, str) else v for v in self.value]
            return fv in values
        if self.operator == "not_in":
            fv = field_value.lower() if isinstance(field_value, str) else field_value
            values = [v.lower() if isinstance(v, str) else v for v in self.value]
            return fv not in values
        if self.operator in _COMPARATORS:
            try:
                return _COMPARATORS[self.operator](field_value, self.value)
            except TypeError:
                return False

        raise RuleLoadError(f"Unknown operator '{self.operator}' on field '{self.field}'")


class _Rule:
    """A single compiled detection rule."""

    __slots__ = (
        "id", "name", "description", "source", "types", "match_all",
        "conditions", "severity", "mitre", "reason_template",
    )

    def __init__(self, raw: dict):
        self.id = raw["id"]
        self.name = raw["name"]
        self.description = raw.get("description", "")
        self.source = raw.get("source", "any")
        self.types = set(raw.get("types", []) or [])
        self.match_all = raw.get("match_all", True)
        self.conditions = [
            _Condition(c["field"], c["operator"], c.get("value"))
            for c in raw.get("conditions", [])
        ]
        self.severity = raw["severity"]
        self.mitre = raw["mitre"]
        self.reason_template = raw.get("reason", self.name)

    def type_matches(self, event_type: str) -> bool:
        return not self.types or event_type in self.types

    def evaluate(self, event: dict) -> bool:
        if not self.conditions:
            return False
        results = (c.matches(event) for c in self.conditions)
        return all(results) if self.match_all else any(results)

    def render_reason(self, event: dict) -> str:
        def _substitute(match: re.Match) -> str:
            value = _get_field(event, match.group(1))
            return "?" if value is None else str(value)

        return _TEMPLATE_TOKEN.sub(_substitute, self.reason_template)


class RuleEngine:
    """
    Loads a YAML rule config and evaluates normalized event documents
    (as retrieved from MongoDB) against it.

    Usage:
        engine = RuleEngine("rules/rules.yaml")
        alerts = engine.evaluate(event_doc)
    """

    def __init__(self, rules_path: str | Path):
        self.rules_path = Path(rules_path)
        self._rules: list[_Rule] = []
        # Index: event source -> list of rules for O(1) candidate lookup
        # instead of scanning all N rules on every event.
        self._index: dict[str, list[_Rule]] = defaultdict(list)
        self.load()

    def load(self):
        if not self.rules_path.exists():
            raise RuleLoadError(f"Rules file not found: {self.rules_path}")

        with open(self.rules_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}

        raw_rules = data.get("rules", [])
        if not isinstance(raw_rules, list):
            raise RuleLoadError("'rules' must be a list")
        try:
            self._rules = [_Rule(r) for r in raw_rules]
        except (KeyError, TypeError) as exc:
            raise RuleLoadError(f"Invalid rule definition: {exc}") from exc

        self._index = defaultdict(list)
        for rule in self._rules:
            self._index[rule.source].append(rule)

    def _candidate_rules(self, event: dict) -> list[_Rule]:
        source = event.get("source", "")
        event_type = event.get("type", "")
        candidates = self._index.get(source, []) + self._index.get("any", [])
        return [r for r in candidates if r.type_matches(event_type)]

    def evaluate(self, event: dict) -> list[dict]:
        """
        Evaluate a single normalized event document against all applicable
        rules. Returns a list of enriched alert dicts (empty if no match).
        """
        alerts = []
        for rule in self._candidate_rules(event):
            if rule.evaluate(event):
                alerts.append(self._build_alert(event, rule))
        return alerts

    def evaluate_batch(self, events: list[dict]) -> list[dict]:
        """Evaluate many events at once (e.g. a page pulled from MongoDB)."""
        alerts = []
        for event in events:
            alerts.extend(self.evaluate(event))
        return alerts

    @staticmethod
    def _build_alert(event: dict, rule: "_Rule") -> dict:
        # Strip database-only identifiers; preserve the canonical event_id.
        event_copy = {k: v for k, v in event.items() if k not in {"_id", "id"}}
        return {
            "event": event_copy,
            "rule_id": rule.id,
            "rule_name": rule.name,
            "severity": rule.severity,
            "mitre": rule.mitre,
            "reason": rule.render_reason(event),
        }
