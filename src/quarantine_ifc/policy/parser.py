"""Bounded, non-constructing YAML event reader. All scalar values stay strings."""

import yaml
from yaml.events import (
    AliasEvent, DocumentStartEvent, MappingStartEvent, MappingEndEvent,
    SequenceStartEvent, SequenceEndEvent, ScalarEvent,
)


class PolicyParseError(ValueError):
    """Invalid policy, with no raw policy contents included in the message."""


def parse(text: str):
    if type(text) is not str:
        raise PolicyParseError("policy must be text")
    try:
        if len(text) > 65536 or len(text.encode("utf-8")) > 65536:
            raise PolicyParseError("policy size limit")
        # Each frame is [container, pending mapping key]. This avoids recursive
        # composition/construction, and checks depth/list limits before insertion.
        stack = []
        root = None
        documents = 0

        def insert(value):
            nonlocal root
            if not stack:
                root = value
                return
            frame = stack[-1]
            container = frame[0]
            if isinstance(container, list):
                if len(container) >= 100:
                    raise PolicyParseError("list limit")
                container.append(value)
            elif frame[1] is None:
                if not isinstance(value, str) or value in container:
                    raise PolicyParseError("invalid or duplicate mapping key")
                frame[1] = value
            else:
                container[frame[1]] = value
                frame[1] = None

        for event in yaml.parse(text, Loader=yaml.BaseLoader):
            if isinstance(event, AliasEvent) or getattr(event, "anchor", None) is not None:
                raise PolicyParseError("aliases and anchors forbidden")
            if getattr(event, "tag", None) is not None:
                raise PolicyParseError("explicit tags forbidden")
            if isinstance(event, DocumentStartEvent):
                documents += 1
                if documents > 1 or event.tags or event.version:
                    raise PolicyParseError("documents or directives forbidden")
            elif isinstance(event, (MappingStartEvent, SequenceStartEvent)):
                if len(stack) >= 8:
                    raise PolicyParseError("depth limit")
                container = {} if isinstance(event, MappingStartEvent) else []
                insert(container)
                stack.append([container, None])
            elif isinstance(event, (MappingEndEvent, SequenceEndEvent)):
                stack.pop()
            elif isinstance(event, ScalarEvent):
                insert(event.value)
        if documents != 1:
            raise PolicyParseError("exactly one document required")
        return root
    except (yaml.YAMLError, UnicodeError, RecursionError):
        raise PolicyParseError("invalid YAML") from None


def mapping(value, required, optional=()):
    if type(value) is not dict or not set(required) <= value.keys() or value.keys() - set(required) - set(optional):
        raise PolicyParseError("invalid mapping fields")
    return value


def strings(value, *, nonempty=False):
    if type(value) is not list or (nonempty and not value):
        raise PolicyParseError("expected string list")
    if any(type(item) is not str or not item or any(c in item for c in "*?[]") for item in value):
        raise PolicyParseError("expected exact nonempty identifiers")
    if len(value) != len(set(value)):
        raise PolicyParseError("duplicate list entries")
    return frozenset(value)
