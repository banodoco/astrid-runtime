"""Validate detached commit values against the installed contract artifacts."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import sys
from collections import OrderedDict
from contextvars import ContextVar
from functools import cache, lru_cache
from importlib.resources import files
from threading import Lock
from typing import Protocol, cast
from urllib.parse import urljoin

from ._timeline_reopen_diagnostics import count_reopen_work
from .contract_metadata import SCHEMA_DIGEST
from .errors import ValidationError
from .util import canonical_json

_CANONICAL_DOCUMENT = "CanonicalDocument"
_DOCUMENT_MEMO_LIMIT = 256
_document_memo = OrderedDict()
_document_memo_lock = Lock()

# Records have a memo of their own. An edit brings a document for every
# command, so an edit with a few hundred commands would push its own record
# out of the document memo before anything asks for it again.
_RECORDER = "Recorder"
_RECORD_MEMO_LIMIT = 64
# The full check takes about six stack frames per level of nesting. A record
# this deep needs some 200 of the 512 that a lookup makes sure are free.
_RECORD_DEPTH_LIMIT = 32
_record_memo = OrderedDict()
_record_memo_lock = Lock()

# Only the audited installed contract has the local, annotation-independent
# references below. A regenerated bundle starts on the uncached path until
# its schema closure is reviewed again. Plan 35 re-pinned the v33 contract
# digest (SCHEMA_DIGEST d21fd2df... -> 3b296494...); the timeline-commit
# bundle closure is unchanged (_REVIEWED_BUNDLE still matches), so the
# review is re-pinned to the new SCHEMA_DIGEST rather than dropping the memo.
# Plan 91 (AG-A9) changed only timeline-config.schema.json (TimelineOutput.fps
# and AssetEntry.fps widened). The four reviewed targets' $ref closure lives in
# edit-command.json and timeline-commit.json, which are byte-identical, so the
# review carries over and only _REVIEWED_BUNDLE is re-pinned. Plan 80 (IP-2)
# added the cloneProjectMedia route and MediaCloneRequest/MediaImport.transfer
# to workspace-v1.yaml only; the four reviewed targets' $ref closure is
# untouched, so the review carries over again and only the contract digest is
# re-pinned to the new SCHEMA_DIGEST.
_REVIEWED_CONTRACT = "sha256:5ccd314a0125039ad7261b51efd03b114a4a56c98c853e2ce00d527fb4409407"
_REVIEWED_BUNDLE = "76a3cdc2c715952b4760eb4d46ff1a85784ce0216ab92f367d4a0a85d118de58"
_SCHEMA_URI = "https://astrid.haus/workspace/v1/schemas/"
_REVIEWED_TARGETS = (
    ("edit-command.json", "JSON"),
    ("edit-command.json", "AgentState"),
    ("timeline-commit.json", "AgentState"),
    ("timeline-commit.json", "CommitRead"),
)
_SUBTREE_MIN_BYTES = 64
_SUBTREE_DEPTH_LIMIT = 12
_SUBTREE_ENTRY_LIMIT = 4096
_SUBTREE_BYTES_LIMIT = 16 * 1024 * 1024
_SUBTREE_KEY_LIMIT = 128 * 1024
_prepared_memo_active = ContextVar("prepared_memo_active", default=False)


class _SubtreeMemo:
    """Bounded success-only LRU; no mutable instances or errors are retained."""

    def __init__(self, entries=_SUBTREE_ENTRY_LIMIT, size=_SUBTREE_BYTES_LIMIT,
                 key_size=_SUBTREE_KEY_LIMIT):
        self.entries = OrderedDict()
        self.size = 0
        self.entry_limit = entries
        self.byte_limit = size
        self.key_limit = key_size
        self.lock = Lock()

    def contains(self, key):
        with self.lock:
            if key not in self.entries:
                return False
            self.entries.move_to_end(key)
            return True

    def remember(self, key):
        size = len(key[1])
        if size > self.key_limit or size > self.byte_limit or self.entry_limit < 1:
            return
        with self.lock:
            if key in self.entries:
                self.entries.move_to_end(key)
                return
            self.entries[key] = None
            self.size += size
            while len(self.entries) > self.entry_limit or self.size > self.byte_limit:
                removed, _ = self.entries.popitem(last=False)
                self.size -= len(removed[1])


_prepared_subtrees = _SubtreeMemo()


def _subtree_bytes(instance):
    # finite_json has checked this privately captured graph. Scalar leaves
    # have no descendants worth memoising, even when a string is long.
    if type(instance) is not dict and type(instance) is not list:
        return None
    try:
        encoded = canonical_json(instance).encode()
    except (RecursionError, TypeError, ValueError):
        # Encoding failure is not a schema failure (e.g. a lone surrogate).
        return None
    if not _SUBTREE_MIN_BYTES <= len(encoded) <= _prepared_subtrees.key_limit:
        return None
    # Bound the recursive schema depth before allowing a hit to omit traversal.
    pending = [(instance, 0)]
    while pending:
        item, depth = pending.pop()
        if depth > _SUBTREE_DEPTH_LIMIT:
            return None
        if type(item) is dict or type(item) is list:
            children = item.values() if type(item) is dict else item
            pending.extend((child, depth + 1) for child in children
                           if type(child) is dict or type(child) is list)
    return encoded


def _has_subtree_recursion_headroom():
    # The re-aim includes recursive JSON references reached at arbitrary
    # ancestor depths. Check current stack headroom before each eligible ref.
    # A shallow subtree near the recursion limit must not bypass a refusal.
    depth = sys.getrecursionlimit() - 512
    if depth <= 0:
        return False
    try:
        sys._getframe(depth)
    except ValueError:
        return True
    return False


def _reviewed_item_nodes(bundle, registry):
    if SCHEMA_DIGEST != _REVIEWED_CONTRACT:
        return {}
    try:
        raw = files("runtime_protocol").joinpath(
            "schemas/timeline-commit-bundle.json"
        ).read_bytes()
    except OSError:
        return {}
    if hashlib.sha256(raw).hexdigest() != _REVIEWED_BUNDLE:
        return {}
    # Check the loaded generation as well as the installed bytes. Resource
    # contents are retained by the registry, not looked up by instance identity.
    if canonical_json(bundle) != canonical_json(json.loads(raw)):
        return {}
    for uri, resource in bundle["resources"].items():
        if canonical_json(registry.contents(uri)) != canonical_json(resource):
            return {}
    targets = {
        f"{_SCHEMA_URI}{resource}#/$defs/{name}":
        registry.contents(_SCHEMA_URI + resource)["$defs"][name]
        for resource, name in _REVIEWED_TARGETS
    }
    generation = object()
    nodes = {}

    def visit(node, uri, pointer):
        if isinstance(node, dict):
            ref = node.get("$ref")
            # Match only pure reference nodes to the four reviewed targets,
            # never a sibling keyword, enclosing record or other definition.
            if len(node) == 1 and isinstance(ref, str):
                target = urljoin(uri, ref)
                if target in targets:
                    location = f"{uri}#{pointer}"
                    namespace = (generation, SCHEMA_DIGEST, _REVIEWED_BUNDLE,
                                 location, target)
                    nodes[id(node)] = (node, targets[target], namespace)
            for key, child in node.items():
                escaped = key.replace("~", "~0").replace("/", "~1")
                visit(child, uri, f"{pointer}/{escaped}")
        elif isinstance(node, list):
            for index, child in enumerate(node):
                visit(child, uri, f"{pointer}/{index}")

    for uri in bundle["resources"]:
        visit(registry.contents(uri), uri, "")
    return nodes


def _memoized_reference(original, nodes):
    from referencing.exceptions import Unresolvable

    def reference(validator, ref, instance, schema):
        entry = nodes.get(id(schema))
        if (entry is None or entry[0] is not schema
                or (type(instance) is not dict and type(instance) is not list)
                or not _prepared_memo_active.get()
                or not _has_subtree_recursion_headroom()):
            return original(validator, ref, instance, schema)
        # Match both the original ref node and its resolved target. The
        # reviewed bundle has only static references in this closure.
        try:
            resolved = _validator_resolver(validator).lookup(ref)
        except Unresolvable:
            return original(validator, ref, instance, schema)
        if resolved.contents is not entry[1]:
            return original(validator, ref, instance, schema)
        encoded = _subtree_bytes(instance)
        if encoded is None:
            return original(validator, ref, instance, schema)
        memo = _prepared_subtrees
        key = (entry[2], encoded)
        if memo.contains(key):
            return ()
        return _remember_success(original(validator, ref, instance, schema), memo, key)

    return reference


def _remember_success(errors, memo, key):
    # Forward the original error iterator without changing its order or path.
    # A partial traversal, error or exception never publishes a success.
    failed = False
    for error in errors:
        failed = True
        yield error
    if not failed:
        memo.remember(key)


def finite_json(value) -> None:
    active = set()
    parents = []
    children = iter((value,))
    while True:
        for item in children:
            kind = type(item)
            if kind is str or kind is int or kind is bool or item is None:
                continue
            if kind is float and math.isfinite(item):
                continue
            if kind is not dict and kind is not list:
                raise ValidationError("commit value must contain only finite JSON")
            if id(item) in active:
                raise ValidationError("commit value must not contain cycles")
            if kind is dict and any(type(key) is not str for key in item):
                raise ValidationError("commit JSON object keys must be strings")
            active.add(id(item))
            # Keep only container frames; scalar children need no pending tuples.
            parents.append((item, children))
            # Capture sibling references when entering a container, matching
            # the eager pending stack without allocating one tuple per child.
            children = reversed(tuple(item.values() if kind is dict else item))
            break
        else:
            if not parents:
                return
            parent, children = parents.pop()
            active.remove(id(parent))


def _capture_json_containers(value):
    """Own the mutable containers while preserving raw types, aliases and cycles."""
    if type(value) is not dict and type(value) is not list:
        return value

    captured = value.copy()
    copies = {id(value): (value, captured)}
    pending = [captured]
    while pending:
        target = pending.pop()
        if type(target) is dict:
            # Let finite_json refuse invalid keys without looking them up.
            if any(type(key) is not str for key in target):
                continue
            keys = target
        else:
            keys = range(len(target))
        for key in keys:
            item = target[key]
            if type(item) is not dict and type(item) is not list:
                continue
            retained = copies.get(id(item))
            if retained is None:
                child = item.copy()
                # Keep the original alive while using its identity.
                copies[id(item)] = (item, child)
                pending.append(child)
            else:
                child = retained[1]
            target[key] = child
    return captured


def detached(value):
    finite_json(value)
    return copy.deepcopy(value)


def digest(value):
    return "sha256:" + hashlib.sha256(canonical_json(value).encode()).hexdigest()


class _ValidatorWithResolver(Protocol):
    _resolver: object


def _validator_resolver(validator):
    return cast(_ValidatorWithResolver, validator)._resolver


@cache
def _schema_resources():
    from referencing import Registry, Resource
    from referencing.exceptions import NoSuchResource
    from referencing.jsonschema import DRAFT202012

    def unavailable(uri):
        raise NoSuchResource(ref=uri)

    bundle = json.loads(
        files("runtime_protocol")
        .joinpath("schemas/timeline-commit-bundle.json")
        .read_text(encoding="utf-8")
    )
    registry = Registry(retrieve=unavailable)
    for uri, schema in bundle["resources"].items():
        resource = Resource.from_contents(
            copy.deepcopy(schema), default_specification=DRAFT202012
        )
        registry = registry.with_resource(uri, resource)
        if resource.id() is not None:
            registry = registry.with_resource(resource.id(), resource)
    return bundle, registry


@cache
def _validator(definition: str):
    from jsonschema import Draft202012Validator

    bundle, registry = _schema_resources()
    if definition not in bundle["resources"][bundle["root"]]["$defs"]:
        raise ValidationError("unknown commit schema definition")
    nodes = _reviewed_item_nodes(bundle, registry) if definition == "PreparedCommit" else {}
    validator = _reuse_schema_validators(Draft202012Validator, nodes)(
        {"$ref": bundle["root"] + "#/$defs/" + definition}, registry=registry
    )
    return validator.evolve(
        _resolver=_reuse_schema_resolution(_validator_resolver(validator))
    )


def _reuse_schema_validators(base, item_nodes=None):
    from threading import RLock

    from jsonschema.validators import extend

    keywords = {}
    if item_nodes:
        keywords["$ref"] = _memoized_reference(base.VALIDATORS["$ref"], item_nodes)
    validator = extend(base, validators=keywords)
    evolve = validator.evolve
    compiled = OrderedDict()
    lock = RLock()

    def reuse(self, **changes):
        if len(changes) != 2 or "schema" not in changes or "_resolver" not in changes:
            return evolve(self, **changes)
        schema, resolver = changes["schema"], changes["_resolver"]
        key = (id(self), id(schema), id(resolver))
        entry = compiled.get(key)
        if entry is not None:
            return entry[3]
        with lock:
            child = evolve(self, **changes)
            # Retain all identity-keyed objects until eviction. Only schema setup
            # is reused; validation still traverses each instance with fresh errors.
            compiled[key] = (self, schema, resolver, child)
            if len(compiled) > 256:
                compiled.popitem(last=False)
            return child

    validator.evolve = reuse
    return validator


def _reuse_schema_resolution(resolver):
    # Cache only schema lookups, keyed by the identity of the complete resolver
    # state (including registry, base URI and dynamic scope), never by a value.
    @lru_cache(maxsize=256)
    def lookup(state, ref):
        resolved = state.resolver.lookup(ref)
        return type(resolved)(resolved.contents, Resolver(resolved.resolver))

    class Resolver:
        def __init__(self, resolver):
            self.resolver = resolver

        def lookup(self, ref):
            return lookup(self, ref)

        def in_subresource(self, resource):
            child = self.resolver.in_subresource(resource)
            return self if child is self.resolver else Resolver(child)

        def dynamic_scope(self):
            return self.resolver.dynamic_scope()

    return Resolver(resolver)


def _validate_canonical_document(value, compiled):
    try:
        encoded = canonical_json(value).encode()
    except (RecursionError, TypeError, ValueError):
        # Some finite JSON accepted by the schema cannot be encoded here.
        count_reopen_work("document_schema_cache_misses")
        compiled.validate(value)
        return

    key = (SCHEMA_DIGEST, _CANONICAL_DOCUMENT, id(compiled), hashlib.sha256(encoded).digest())
    with _document_memo_lock:
        if _document_memo.get(key) is compiled:
            _document_memo.move_to_end(key)
            count_reopen_work("document_schema_cache_hits")
            return

    count_reopen_work("document_schema_cache_misses")
    compiled.validate(value)
    with _document_memo_lock:
        # Only successful checks enter the memo. Keep the validator alive while
        # its identity is part of the key so Python cannot recycle that identity.
        _document_memo[key] = compiled
        _document_memo.move_to_end(key)
        if len(_document_memo) > _DOCUMENT_MEMO_LIMIT:
            _document_memo.popitem(last=False)
            count_reopen_work("document_schema_cache_evictions")


def _nests_within(value, limit):
    level = [value]
    for _ in range(limit + 1):
        level = [child for item in level
                 for child in (item.values() if type(item) is dict else item)
                 if type(child) is dict or type(child) is list]
        if not level:
            return True
    return False


def _record_key(value):
    """The memo key of exactly these bytes, or None if only the full check may answer.

    Running out of stack is a refusal too, and a hit would skip it. So the memo
    is used only where the full check of this record is sure to fit.
    """
    if (type(value) is not dict or not _has_subtree_recursion_headroom()
            or not _nests_within(value, _RECORD_DEPTH_LIMIT)):
        return None
    try:
        encoded = canonical_json(value).encode()
    except (RecursionError, TypeError, ValueError):
        # Encoding failure is not a schema failure (e.g. a lone surrogate).
        return None
    return SCHEMA_DIGEST, hashlib.sha256(encoded).digest()


def _recalls_record(key, compiled):
    with _record_memo_lock:
        if key is None or _record_memo.get(key) is not compiled:
            return False
        _record_memo.move_to_end(key)
        return True


def _remember_record(key, compiled):
    """Remember a record that has just passed. A refused one never gets here."""
    if key is None:
        return
    with _record_memo_lock:
        _record_memo[key] = compiled
        _record_memo.move_to_end(key)
        if len(_record_memo) > _RECORD_MEMO_LIMIT:
            _record_memo.popitem(last=False)


def _prepared_records_are_a_recorder():
    """Whether the installed schema types PreparedCommit.records as exactly Recorder.

    Only then has a PreparedCommit that passed also passed its records. If the
    contract ever changes this, records go back to a full check of their own.
    """
    bundle, registry = _schema_resources()
    root = registry.resolver(bundle["root"])
    prepared = root.lookup("#/$defs/PreparedCommit")
    reference = prepared.contents.get("properties", {}).get("records")
    return (reference == {"$ref": "#/$defs/Recorder"}
            and prepared.resolver.lookup(reference["$ref"]).contents
            is root.lookup("#/$defs/Recorder").contents)


def validate_commit_value(value, definition: str) -> None:
    """Raise Runtime ValidationError without changing the submitted JSON value.

    Schema dependencies are loaded only when validation is requested; importing
    this module or the provider ABI requires only the standard library.
    """
    if definition in (_CANONICAL_DOCUMENT, "PreparedCommit", _RECORDER):
        # Run the ordinary finite/raw guard on the same owned snapshot used
        # for the memo key and for schema validation.
        value = _capture_json_containers(value)
    finite_json(value)
    from jsonschema.exceptions import ValidationError as SchemaValidationError
    from referencing.exceptions import Unresolvable

    try:
        compiled = _validator(definition)
        if definition == _CANONICAL_DOCUMENT:
            _validate_canonical_document(value, compiled)
        elif definition == _RECORDER:
            key = _record_key(value)
            if not _recalls_record(key, compiled):
                compiled.validate(value)
                _remember_record(key, compiled)
        elif definition == "PreparedCommit":
            token = _prepared_memo_active.set(_has_subtree_recursion_headroom())
            try:
                compiled.validate(value)
            finally:
                _prepared_memo_active.reset(token)
            # These records have passed as part of it. Near the recursion limit there
            # is no key, so remembering them can never fail a valid commit.
            key = _record_key(value.get("records"))
            if key is not None and _prepared_records_are_a_recorder():
                _remember_record(key, _validator(_RECORDER))
        else:
            compiled.validate(value)
    except SchemaValidationError as exc:
        raise ValidationError(f"invalid {definition}: {exc.message}") from exc
    except (Unresolvable, RecursionError) as exc:
        raise ValidationError(
            f"cannot validate {definition} against the installed contract"
        ) from exc
