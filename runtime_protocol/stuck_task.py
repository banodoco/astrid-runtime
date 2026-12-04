"""One advisory stuck-local judge; absence is never automatic stop proof."""
from datetime import datetime, timezone
import json
import shlex
from pathlib import Path
from . import platform
from .auth import CredentialStore

STUCK_LOCAL_TASK_GRACE_SECONDS = 5 * 60
LOCAL_EXECUTOR = "astrid-pack-host"


def stuck_local_task(connection, task_id, *, support_root=None, receipt=None, observed_at=None):
    observed_at = observed_at or datetime.now(timezone.utc)
    task = connection.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
    if not task or task['status'] not in {'running', 'cancel_requested'} or task['executor_id'] != LOCAL_EXECUTOR:
        return None
    attempt = connection.execute("SELECT * FROM attempts WHERE id=? AND settled=0", (task['attempt_id'],)).fetchone()
    binding = connection.execute("SELECT * FROM execution_bindings WHERE task_id=?", (task_id,)).fetchone()
    if (not attempt or not binding or binding['executor_id'] != LOCAL_EXECUTOR
            or any(attempt[key] != task[field] for key, field in
                   [('lease_id', 'lease_token'), ('fence', 'lease_fence'), ('runtime_epoch', 'runtime_epoch')])
            or any(binding[key] != attempt[field] for key, field in
                   [('attempt_id', 'id'), ('lease_id', 'lease_id'), ('fence', 'fence'), ('runtime_epoch', 'runtime_epoch')])):
        return None
    try:
        resolved = json.loads(binding['resolved_target_json'])
        if resolved['actual']['kind'] != 'machine' or resolved['verification']['verified'] is not True:
            return None
        # Remote custody is ineligible even for a machine-shaped target.
        # An older remote generation must not taint a later local attempt.
        if connection.execute(
                "SELECT 1 FROM events WHERE task_id=? AND kind='task.remote_activation_qualified' "
                "AND json_extract(payload_json, '$.executor_incarnation')=? LIMIT 1",
                (task_id, resolved['executor_incarnation'])).fetchone():
            return None
        reservations = connection.execute(
            'SELECT lease_expires_at FROM reservations WHERE task_id=? AND lease_token=? AND released_at IS NULL',
            (task_id, attempt['lease_id'])).fetchall()
        deadlines = [attempt['lease_expires_at'], task['lease_expires_at'],
                     *[row['lease_expires_at'] for row in reservations]]
        if task['lease_expires_at'] is None and not reservations:
            # Older boots discarded the last renewed task deadline. Without a
            # reservation retaining it, wait a full grace since recovery too.
            recovery = connection.execute(
                "SELECT created_at FROM events WHERE task_id=? AND kind='task.runtime_recovered' ORDER BY id DESC LIMIT 1",
                (task_id,)).fetchone()
            if recovery:
                deadlines.append(recovery['created_at'])
        deadline = max(datetime.fromisoformat(value.replace('Z', '+00:00')) for value in deadlines if value)
        age = int((observed_at - deadline).total_seconds())
        if age < STUCK_LOCAL_TASK_GRACE_SECONDS:
            return None
        if receipt is None and support_root is not None:
            metadata = CredentialStore(Path(support_root) / 'credentials', read_only=True).actor_metadata(LOCAL_EXECUTOR)
            receipt = (metadata or {}).get('local_launch_receipt')
        machine_ids = {receipt['machine_id']} if receipt and receipt.get('machine_id') else set()
        if support_root is not None:
            identity_path = Path(support_root) / 'local-worker-identity.json'
            if identity_path.is_file() and not identity_path.is_symlink():
                machine_ids.update(json.loads(identity_path.read_text())['machine_ids'])
        if resolved['actual']['id'] not in machine_ids:
            return None
        matching_receipts = []
        if receipt:
            matching_receipts.append(receipt)
        if support_root is not None:
            checkpoint_path = Path(support_root) / 'local-worker-relinquish.json'
            if checkpoint_path.is_file() and not checkpoint_path.is_symlink():
                matching_receipts.append(json.loads(checkpoint_path.read_text())['receipt'])
        for known in matching_receipts:
            if (known.get('executor_incarnation') != resolved['executor_incarnation']
                    or known.get('evidence_digest') != resolved['verification']['evidence_digest']):
                continue
            for name in ('host', 'worker', 'engine', 'engine_listener'):
                if name not in known:
                    continue
                process = known[name]
                try:
                    current = platform.process_identity(process['pid'])
                except ProcessLookupError:
                    current = None
                if current is not None and platform.process_birth_matches(process['birth_id'], current.get('birth_id') or '') is not False:
                    return None
        identity = {'attempt_id': attempt['id'], 'lease_id': attempt['lease_id'],
                    'fence': attempt['fence'], 'runtime_epoch': attempt['runtime_epoch'],
                    'executor_incarnation': resolved['executor_incarnation'],
                    'evidence_digest': resolved['verification']['evidence_digest']}
        return {**identity, 'hint': stuck_task_hint(task_id, task['capability'], age), 'expired_seconds': age}
    except (KeyError, TypeError, ValueError, OSError):
        return None


def stuck_task_hint(task_id, capability, age):
    return (f"Task `{task_id}` (`{capability}`) has been cancelling for `{age}s` and its pack host is no longer running. "
            "If nothing is still rendering (check `ps` for ffmpeg, node or chrome under the Runtime user), "
            f"clear it: `python -m astrid_runtime tasks clear --confirm-stopped {shlex.quote(task_id)}`.")


def confirmation_identity(marker):
    return {key: value for key, value in marker.items() if key not in {'hint', 'expired_seconds'}}
