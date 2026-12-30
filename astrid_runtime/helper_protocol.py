"""The update helper protocol, owned by the Runtime (Plan 30 UR-16a).

``astrid_runtime.update.UpdateAdmission`` starts the selected installation's helper
(``astrid.installer.update_job.main`` in the Agent) with the selected Python, writes one
JSON request to its standard input and reads one JSON reply from its standard output.
The helper exits 0 with a result and 1 with a refusal.

This module is the one description of that exchange: a JSON Schema written in Python.
Both repositories validate against it. The Runtime proves the requests its own code
sends and the replies its own checks read (``tests/test_helper_protocol.py``); the Agent
proves the replies its helper prints (``tests/test_installer_helper_protocol.py``). A
repository without the Runtime package installed loads this file by path instead.

The schema lives outside ``contract/`` on purpose. A schema added there changes
``SCHEMA_DIGEST``, which switches off ``supportsFullV2Commit`` in the App. Nothing
under ``contract/`` references this module.

Reading a reply. ``reply_kind`` sorts a reply the way ``UpdateAdmission`` reads it:

``result``
    Exit 0 and a reply shaped for its action.
``refused``
    Exit 1 and a refusal: the helper declined and accepted nothing from this request.
``unknown``
    A well-formed reply whose acknowledgement is unknown: a refusal with disposition
    ``acknowledgement-unknown``, or a launch whose ``launch_status`` is ``launching`` or
    ``unknown``. The operation may have started, so the Runtime launches nothing again
    and asks to observe.
``malformed``
    Anything else: not a JSON object, a failed exit without a refusal, or a reply the
    action's schema rejects. The Runtime refuses it with its own reason and never acts
    on its content.

Unknown keys are accepted everywhere, so the Agent may add a field without a protocol
change. Enumerated values are closed: a new action, state, disposition, status or
reason is a protocol change, and a test in each repository fails until this schema
names it.
"""
from __future__ import annotations

from functools import lru_cache

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

DIALECT = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_ID = "https://astrid.haus/helper-protocol/v1/schema.json"

# Every action the Runtime's request path sends. Prepare is the request with no action key.
RUNTIME_ACTIONS = ("availability", "reconcile", "prepare", "accept", "launch")
# Every action the helper answers. `fail` is sent only by the helper's own worker.
HELPER_ACTIONS = ("availability", "reconcile", "prepare", "accept", "fail", "launch")

JOB_FORMAT = "astrid-update-job/v1"
JOB_STATES = ("accepted", "launching", "active", "updated", "rolled_back", "failed", "recovery-needed")
OUTCOME_STATES = ("updated", "rolled_back", "failed")  # a terminal state with a result

# What reconcile answers when asked whether an earlier operation continues.
RECONCILE_DISPOSITIONS = ("continued-existing", "recovered-this-request", "confirmed-prior", "prepare-new")
# The dispositions whose reply carries that earlier operation's job.
JOB_DISPOSITIONS = ("continued-existing", "recovered-this-request", "confirmed-prior")
# The private route outcome the helper publishes with a job (route_disposition.disposition).
ROUTE_DISPOSITIONS = ("accepted-new", "continued-existing", "recovered-this-request",
                     "confirmed-prior", "acknowledgement-unknown")
ROUTE_BLOCKERS = ("held", "cleared")

LAUNCH_STATUSES = ("not-issued", "launching", "acknowledged", "failed", "refused", "unknown", "not-started")
# A launch reply the Runtime reads as "it may have launched": observe, never launch again.
UNACKNOWLEDGED_LAUNCH_STATUSES = ("launching", "unknown")

ATTEMPT_PHASES = ("reserved", "submitted", "claimed", "retired", "settled")
ATTEMPT_SUBMITS = ("not-issued", "spent", "acknowledged", "unknown")

# Why the helper refuses a request, in its own words. The Runtime keeps `busy`,
# `autostart-off` and the two system reasons as refusal reasons of its own. Any other
# helper reason reads as a failed helper: the request is refused with the Runtime's own
# reason and never with the helper's.
REFUSAL_REASONS = ("busy", "needs-repair", "autostart-off", "acknowledgement-unknown",
                   "legacy-update-record", "unsupported-service-manager", "windows-upgrade-unsupported")
# Why an installed system cannot run an update job.
UNAVAILABLE_REASONS = ("unsupported-service-manager", "windows-upgrade-unsupported")

# How the Runtime reads one helper reply.
RESULT, REFUSED, UNKNOWN, MALFORMED = "result", "refused", "unknown", "malformed"


class HelperProtocolError(ValueError):
    """A request or reply outside this schema."""


def _enum(values):
    return {"type": "string", "enum": list(values)}


def _definition(name):
    return {"$ref": "#/$defs/" + name}


_HEX32 = {"type": "string", "pattern": "^[0-9a-f]{32}$"}
_SHA256 = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
_PATH = {"type": "string", "minLength": 1}
_RELEASE = {"type": "integer", "minimum": 0}
_IDENTITY = {
    "type": "object",
    "required": ["release", "managed_by"],
    "properties": {"release": _RELEASE, "managed_by": {"type": ["string", "null"]}},
}

# An update operation's durable record, as the helper writes it to install.json and
# projects into a reply. Keys the Runtime does not read are typed only where the helper
# sets them.
_JOB = {
    "format": {"const": JOB_FORMAT},
    "operation_id": _HEX32,
    "state": _enum(JOB_STATES),
    "job_name": {"type": "string"},
    "log_path": _PATH,
    "program_root": _PATH,
    "data_root": _PATH,
    "home": _PATH,
    "old_instance_id": {"type": "string", "minLength": 1, "maxLength": 128},
    "old_identity": _IDENTITY,
    "old_version": {"type": "object"},
    "target_release": _RELEASE,
    "metadata": _definition("prepareMetadata"),
    "bootstrap_proof": {
        "type": "object",
        "required": ["format"],
        "properties": {"format": {"const": "astrid-update-bootstrap-proof/v1"}},
    },
    "route_disposition": _definition("routeDisposition"),
    "attempt": _definition("attempt"),
    "retired_attempts": {"type": "array", "items": _definition("attempt")},
    "accepted_at": {"type": "integer", "minimum": 0},
    "finished_at": {"type": "integer", "minimum": 0},
    "message": {"type": "string"},
    "result": {"type": "string"},
    "transaction_id": {"type": ["string", "null"], "pattern": "^[0-9a-f]{32}$"},
    "platform": {"type": ["object", "null"]},
    "launch_status": _enum(LAUNCH_STATUSES),
    "launch_error": {"type": ["string", "null"]},
    "cleanup_status": {"type": "string"},
    "cleanup_error": {"type": ["string", "null"]},
    "residue": {"type": ["string", "array", "null"]},
    "autostart_snapshot": {},
    "worker_exit_code": {"type": "integer"},
    "worker_log_tail": {"type": ["string", "null"]},
    "worker_wrapper_log_tail": {"type": ["string", "null"]},
    "worker_command_sha256": _SHA256,
    "prior_transaction_present": {"type": "boolean"},
    "prior_transaction_id": {"type": ["string", "null"]},
    "prior_transaction_hash_kind": {"const": "raw-sha256/v1"},
    "prior_transaction_sha256": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"},
}
_JOB_REQUIRED = ["format", "operation_id", "state"]
# A refusal whose acknowledgement is unknown asks the caller to observe and nothing else.
_OBSERVE = {
    "if": {"properties": {"disposition": {"const": "acknowledgement-unknown"}}, "required": ["disposition"]},
    "then": {"required": ["next_action"], "properties": {"next_action": {"const": "observe"}}},
}
_INSTALLATION = {
    "root": _PATH,
    "data_root": _PATH,
    "selection_path": _PATH,
    "old_instance_id": {"type": "string", "minLength": 1, "maxLength": 128},
    "old_identity": _IDENTITY,
    "old_version": {"type": "object"},
}
_URL = {"type": "string", "pattern": "^https?://"}

SCHEMA = {
    "$schema": DIALECT,
    "$id": SCHEMA_ID,
    "title": "Astrid update helper protocol",
    "description": "One request from the Runtime and one reply from the selected installation's "
                   "update helper (astrid.installer.update_job.main).",
    "$defs": {
        "attempt": {
            "description": "The immutable identity of one native launch of an operation.",
            "type": "object",
            "required": ["epoch", "nonce", "phase", "submit"],
            "properties": {
                "epoch": {"type": "integer", "minimum": 1},
                "nonce": _HEX32,
                "phase": _enum(ATTEMPT_PHASES),
                "submit": _enum(ATTEMPT_SUBMITS),
                "wrapper_sha256": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"},
                "descriptor_sha256": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"},
                "retirement": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"},
                "handoff": {"type": ["object", "null"]},
                "claim": {"type": ["object", "null"]},
            },
        },
        "routeDisposition": {
            "type": "object",
            "required": ["format", "blocker", "disposition"],
            "properties": {
                "format": {"const": "astrid-update-route-disposition/v1"},
                "blocker": _enum(ROUTE_BLOCKERS),
                "disposition": _enum(ROUTE_DISPOSITIONS),
                "confirmation": {
                    "type": ["object", "null"],
                    "required": ["operation_id", "outcome", "confirmed"],
                    "properties": {
                        "operation_id": _HEX32,
                        "outcome": _enum(OUTCOME_STATES),
                        "confirmed": {"const": True},
                        "transaction_id": _HEX32,
                        "journal_sha256": _SHA256,
                        "selection_sha256": _SHA256,
                        "ready_instance_id": {"type": ["string", "null"]},
                        "ready_identity": {"type": ["object", "null"]},
                        "message": {"type": "string"},
                    },
                },
            },
        },
        "prepareMetadata": {
            "type": "object",
            "required": ["manifest_sha256", "bootstrap_sha256", "release"],
            "properties": {
                "manifest_path": _PATH,
                "bootstrap_path": _PATH,
                "manifest_sha256": _SHA256,
                "bootstrap_sha256": _SHA256,
                "release": _RELEASE,
            },
        },
        "job": {
            "description": "An update operation's record, as the helper keeps it in install.json.",
            "type": "object",
            "required": _JOB_REQUIRED,
            "properties": _JOB,
        },
        "jobReply": {
            "description": "A job with the route facts the helper adds to a reply.",
            "type": "object",
            "required": _JOB_REQUIRED,
            "properties": {
                **_JOB,
                "disposition": _enum(ROUTE_DISPOSITIONS),
                "blocker": _enum(ROUTE_BLOCKERS),
                "confirmed": {"const": True},
                "outcome": _enum(OUTCOME_STATES),
                "new_admission": {"const": False},
                "next_action": {"const": "observe"},
            },
            **_OBSERVE,
        },
        "observedJob": {
            "description": "How a status read reports a worker that ended without writing its result. "
                           "It is an observation, never a record: persisted is always false.",
            "type": "object",
            "required": ["operation_id", "state", "message", "persisted"],
            "properties": {
                "operation_id": _HEX32,
                "state": _enum(("failed", "recovery-needed")),
                "message": {"type": "string"},
                "persisted": {"const": False},
                "transaction_id": _HEX32,
                "worker_exit_code": {"type": "integer"},
                "worker_log_tail": {"type": ["string", "null"]},
                "worker_wrapper_log_tail": {"type": ["string", "null"]},
            },
        },
        "refusal": {
            "description": "The helper's reply with exit 1. Accept and launch add the route facts "
                           "when they refuse while an operation stays unresolved.",
            "type": "object",
            "required": ["reason", "message"],
            "properties": {
                "state": {"const": "recovery-needed"},
                "reason": _enum(REFUSAL_REASONS),
                "message": {"type": "string"},
                "disposition": _enum(("refused", "acknowledgement-unknown")),
                "blocker": {"const": "held"},
                "operation_id": {"type": ["string", "null"], "pattern": "^[0-9a-f]{32}$"},
                "next_action": {"const": "observe"},
            },
            "dependentRequired": {"disposition": ["blocker"], "blocker": ["disposition"]},
            **_OBSERVE,
        },
        "availabilityReply": {
            "description": "Whether this installation can update itself, and which actions its helper answers.",
            "type": "object",
            "required": ["available"],
            "properties": {
                "available": {"type": "boolean"},
                "reason": _enum(UNAVAILABLE_REASONS),
                "actions": {"type": "array", "items": _enum(HELPER_ACTIONS), "uniqueItems": True},
                "observed_job": _definition("observedJob"),
            },
        },
        "reconcileReply": {
            "type": "object",
            "required": ["disposition"],
            "properties": {
                "disposition": _enum(RECONCILE_DISPOSITIONS),
                "job": _definition("job"),
                "remediation": {"type": "string"},
            },
            "allOf": [{"if": {"properties": {"disposition": {"const": disposition}}, "required": ["disposition"]},
                       "then": {"required": ["job"]}} for disposition in JOB_DISPOSITIONS],
        },
        "prepareReply": {
            "description": "The digests and target release of the inputs the helper selected.",
            **_definition("prepareMetadata"),
        },
        "acceptReply": _definition("jobReply"),
        "launchReply": {**_definition("jobReply"), "required": ["launch_status"]},
        "availabilityRequest": {
            "type": "object",
            "required": ["action"],
            "properties": {"action": {"const": "availability"}},
        },
        "reconcileRequest": {
            "type": "object",
            "required": ["action", *_INSTALLATION],
            "properties": {"action": {"const": "reconcile"}, **_INSTALLATION},
        },
        "prepareRequest": {
            "description": "The one request without an action key; `action` is optional and then `prepare`.",
            "type": "object",
            "required": ["directory", "installed_release", "manifest_url", "bootstrap_url"],
            "properties": {
                "action": {"const": "prepare"},
                "directory": _PATH,
                "installed_release": _RELEASE,
                "manifest_url": _URL,
                "bootstrap_url": _URL,
            },
        },
        "acceptRequest": {
            "type": "object",
            "required": ["action", *_INSTALLATION, "metadata", "job_name", "operation_id", "log_path"],
            "properties": {
                "action": {"const": "accept"},
                **_INSTALLATION,
                "metadata": _definition("prepareMetadata"),
                "job_name": {"type": "string", "pattern": "^astrid-update-[0-9a-f]{32}$"},
                "operation_id": _HEX32,
                "log_path": _PATH,
            },
        },
        "launchRequest": {
            "type": "object",
            "required": ["action", "root", "operation_id"],
            "properties": {"action": {"const": "launch"}, "root": _PATH, "operation_id": _HEX32},
        },
        # The worker's own request; the Runtime never sends it.
        "failRequest": {
            "type": "object",
            "required": ["action", "root", "operation_id"],
            "properties": {"action": {"const": "fail"}, "root": _PATH, "operation_id": _HEX32,
                           "reason": {}},
        },
        "failReply": _definition("job"),
        "request": {"oneOf": [_definition(action + "Request") for action in RUNTIME_ACTIONS]},
    },
}

_RESULT_REPLIES = {"availability": "availabilityReply", "reconcile": "reconcileReply", "prepare": "prepareReply",
                   "accept": "acceptReply", "fail": "failReply", "launch": "launchReply"}
_REGISTRY = Registry().with_resources([(SCHEMA_ID, Resource.from_contents(SCHEMA))])


@lru_cache(maxsize=None)
def _validator(definition):
    # The sub-schema is its own document, so its top reference names the root by its $id.
    return Draft202012Validator({"$ref": SCHEMA_ID + "#/$defs/" + definition}, registry=_REGISTRY)

def _errors(definition, instance):
    return ["/".join(str(part) for part in error.absolute_path) + ": " + error.message
            for error in _validator(definition).iter_errors(instance)]


def request_action(payload):
    """The action a request names, or None when no request in the schema matches it."""
    for action in RUNTIME_ACTIONS:
        if not _errors(action + "Request", payload):
            return action
    return None


def request_errors(payload):
    """Why `payload` is not a request the Runtime may send; empty when it is one."""
    return _errors("request", payload)


def reply_errors(action, reply, *, failed=False):
    """Why `reply` is not a reply to `action`; empty when it is one.

    `failed` is the helper's non-zero exit: the reply must then be a refusal.
    """
    definition = "refusal" if failed else _RESULT_REPLIES.get(action)
    return _errors(definition, reply) if definition else ["action: unknown action " + repr(action)]


def reply_kind(action, reply, *, failed=False):
    """How the Runtime reads one helper reply: result, refused, unknown or malformed.

    Pass the parsed reply, or anything that is not a dict when stdout was not a JSON object.
    """
    if not isinstance(reply, dict) or reply_errors(action, reply, failed=failed):
        return MALFORMED
    if failed:
        return UNKNOWN if reply.get("disposition") == "acknowledgement-unknown" else REFUSED
    if action == "launch" and reply.get("launch_status") in UNACKNOWLEDGED_LAUNCH_STATUSES:
        return UNKNOWN
    return RESULT


def validate_request(payload):
    """Return the action `payload` requests, or raise HelperProtocolError."""
    action = request_action(payload)
    if action is None:
        raise HelperProtocolError("not an update helper request: " + "; ".join(request_errors(payload)))
    return action


def validate_reply(action, reply, *, failed=False):
    """Return the kind of `reply` (see reply_kind), or raise HelperProtocolError when malformed."""
    errors = reply_errors(action, reply, failed=failed)
    if errors:
        raise HelperProtocolError("not a reply to " + repr(action) + ": " + "; ".join(errors))
    return reply_kind(action, reply, failed=failed)
