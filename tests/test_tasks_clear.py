from __future__ import annotations

import hashlib
import json

import pytest

from astrid_runtime import cli
from astrid_runtime.paths import RuntimePaths
from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.store import RealmStore
from tests.http_helpers import Api


def _live_owner(tmp_path, monkeypatch):
    paths = RuntimePaths.sandbox(tmp_path / "home")
    paths.ensure_support_dirs()
    realm_root = paths.realms_dir / "realm"
    RealmStore.initialize(realm_root, realm_id="realm").close()
    daemon = RuntimeDaemon(realm_root, support_root=paths.runtime_support, realm_id="realm").start()
    (paths.runtime_support / "credentials").mkdir(parents=True, exist_ok=True)
    (paths.runtime_support / "credentials" / "owner.token").write_text(daemon.token, encoding="utf-8")
    monkeypatch.setattr(cli, "_paths", lambda _args: paths)
    return paths, daemon


def _task(daemon, task_id="task-clear", *, capability="clear.fixture"):
    digest = "sha256:" + hashlib.sha256(capability.encode()).hexdigest()
    daemon.service.register_capability({
        "capability_id": capability, "definition_digest": digest, "status": "ready",
    })
    created = daemon.service.create_task({
        "capability_id": capability, "capability_digest": digest,
        "input_object_ids": [], "spec": {}, "idempotency_key": "create-" + task_id,
    })
    return created["task"]


def _settlement(daemon, task_id):
    return Api(daemon.endpoint, daemon.token).request("GET", f"/v1/control/tasks/{task_id}/settlement")


def _external_cli_task(daemon):
    from tests.test_execution_binding_contract import CAPABILITY, CAPABILITY_DIGEST, _admit, _claim
    service = daemon.service
    service.register_capability({"capability_id": CAPABILITY, "definition_digest": CAPABILITY_DIGEST,
                                 "required_resource_keys": ["external-gpu"]})
    service.register_executor({"executor_id": "executor-a", "capabilities": [CAPABILITY],
                               "resource_keys": ["external-gpu"], "max_concurrency": 2},
                              idempotency_key="cli-external-register")
    target = {"kind": "runpod", "pod_id": "cli-pod", "provider_account_ref": "account-a"}
    admitted = _admit(service, "cli-external", target)
    attempt = _claim(service, "cli-external-claim", target)
    return admitted["task"]["id"], attempt


@pytest.mark.parametrize("json_output", [True, False])
def test_real_cli_successful_worker_lost_result_is_already_settled(tmp_path, monkeypatch, capsys, json_output):
    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task_id, attempt = _external_cli_task(daemon)
        result = daemon.service.settle_attempt(attempt["attempt_id"], {
            **{key: attempt[key] for key in ("lease_id", "fence", "runtime_epoch")},
            "outputs": [], "result": {"disposition": "lost", "reason": "ordinary worker result"},
        }, idempotency_key="ordinary-worker-lost-result")
        assert result["data"]["state"] == "succeeded"
        observation = _settlement(daemon, task_id)
        assert observation["state"] == "succeeded" and observation["settled"] is True
        assert "lost_disposition" not in observation
        before = list(daemon.service.store.conn.iterdump())
        args = ["tasks", "clear", task_id] + (["--json"] if json_output else [])
        assert cli.main(args) == 0
        output = capsys.readouterr().out
        if json_output:
            row = json.loads(output)["outcomes"][0]
            assert row == {"task_id": task_id, "outcome": "already_settled", "state": "succeeded", "repeated": False}
        else:
            assert "already_settled" in output and "succeeded" in output
            assert "lost" not in output
        assert "remote_stop_confirmed" not in output and "billing_stop_confirmed" not in output
        assert "ordinary worker result" not in output
        assert not daemon.service.store.conn.execute(
            "SELECT 1 FROM events WHERE task_id=? AND kind='task.abandoned'", (task_id,),
        ).fetchone()
        assert list(daemon.service.store.conn.iterdump()) == before
    finally:
        daemon.stop()


@pytest.mark.parametrize("json_output", [True, False], ids=["json", "text"])
@pytest.mark.parametrize("path,value", [
    pytest.param(("valid",), None, id="valid-signal"),
    pytest.param(("lost_disposition",), {}, id="empty-signal"),
    pytest.param(("lost_disposition", "extra"), None, id="extra-property"),
    pytest.param(("lost_disposition", "remote_stop_confirmed"), True, id="extra-remote-stop"),
    pytest.param(("lost_disposition", "billing_stop_confirmed"), True, id="extra-billing-stop"),
    pytest.param(("lost_disposition", "remote_stop_confirmed"), False, id="extra-remote-stop-false"),
    pytest.param(("lost_disposition", "billing_stop_confirmed"), False, id="extra-billing-stop-false"),
    pytest.param(("lost_disposition", ""), None, id="extra-empty-key"),
    pytest.param(("task", "state"), "succeeded", id="nested-state-succeeded"),
    pytest.param(("task", "state"), "cancelled", id="nested-state-cancelled"),
    pytest.param(("task", "state"), None, id="nested-state-null"),
    pytest.param(("missing", "task", "state"), None, id="nested-state-missing"),
    pytest.param(("task", "result", "task_id"), "other-task", id="result-task-mismatch"),
    pytest.param(("task", "result", "task_id"), None, id="result-task-null"),
    pytest.param(("task", "result", "task_id"), "", id="result-task-empty"),
    pytest.param(("task", "result", "task_id"), 123, id="result-task-numeric"),
    pytest.param(("missing", "task", "result", "task_id"), None, id="result-task-missing"),
    pytest.param(("task", "result", "run_id"), "other-run", id="result-run-mismatch"),
    pytest.param(("task", "result", "run_id"), None, id="result-run-null"),
    pytest.param(("task", "result", "run_id"), "", id="result-run-empty"),
    pytest.param(("task", "result", "run_id"), 123, id="result-run-numeric"),
    pytest.param(("missing", "task", "result", "run_id"), None, id="result-run-missing"),
    pytest.param(("task", "run_id"), None, id="canonical-run-null"),
    pytest.param(("task", "run_id"), "", id="canonical-run-empty"),
    pytest.param(("task", "run_id"), " \t", id="canonical-run-blank"),
    pytest.param(("task", "run_id"), 123, id="canonical-run-numeric"),
    pytest.param(("missing", "task", "run_id"), None, id="canonical-run-missing"),
    pytest.param(("lost_disposition",), None, id="null-signal"),
    pytest.param(("lost_disposition",), [], id="nonmapping-signal"),
    pytest.param(("lost_disposition", "reason"), None, id="null-reason"),
    pytest.param(("lost_disposition", "reason"), "", id="empty-reason"),
    pytest.param(("lost_disposition", "reason"), " \t\n", id="blank-reason"),
    pytest.param(("lost_disposition", "reason"), "x" * 4097, id="long-reason"),
    pytest.param(("lost_disposition", "reason"), 123, id="numeric-reason"),
    pytest.param(("lost_disposition", "event_id"), 123, id="numeric-event"),
    pytest.param(("lost_disposition", "event_id"), True, id="boolean-event"),
    pytest.param(("lost_disposition", "event_id"), [], id="array-event"),
    pytest.param(("lost_disposition", "event_id"), {}, id="object-event"),
    pytest.param(("lost_disposition", "event_id"), None, id="null-event"),
    pytest.param(("lost_disposition", "event_id"), "", id="empty-event"),
    pytest.param(("lost_disposition", "event_id"), "event", id="nondecimal-event"),
    pytest.param(("lost_disposition", "attempt_id"), 123, id="numeric-attempt"),
    pytest.param(("lost_disposition", "attempt_id"), True, id="boolean-attempt"),
    pytest.param(("lost_disposition", "attempt_id"), [], id="array-attempt"),
    pytest.param(("lost_disposition", "attempt_id"), {}, id="object-attempt"),
    pytest.param(("lost_disposition", "attempt_id"), None, id="null-attempt"),
    pytest.param(("lost_disposition", "attempt_id"), "", id="empty-attempt"),
    pytest.param(("lost_disposition", "attempt_id"), " ", id="blank-attempt"),
    pytest.param(("lost_disposition", "attempt_id"), "other-attempt", id="mismatched-attempt"),
    pytest.param(("lost_disposition", "reason"), "other reason", id="mismatched-reason"),
    pytest.param(("task_id",), "other-task", id="mismatched-settlement-task"),
    pytest.param(("task", "result"), None, id="null-result"),
    pytest.param(("task", "result", "disposition"), "ordinary", id="ordinary-result"),
    pytest.param(("task", "result", "remote_stop_confirmed"), True, id="remote-stop-true"),
    pytest.param(("task", "result", "remote_stop_confirmed"), 0, id="remote-stop-numeric"),
    pytest.param(("task", "result", "billing_stop_confirmed"), None, id="billing-stop-null"),
    pytest.param(("task", "result", "billing_stop_confirmed"), 0, id="billing-stop-numeric"),
    # The "missing" path prefix removes a property rather than setting it to null.
    pytest.param(("missing", "lost_disposition", "reason"), None, id="missing-reason"),
    pytest.param(("missing", "lost_disposition", "event_id"), None, id="missing-event"),
    pytest.param(("missing", "lost_disposition", "attempt_id"), None, id="missing-attempt"),
    pytest.param(("missing", "task", "result", "remote_stop_confirmed"), None, id="missing-remote-stop"),
    pytest.param(("missing", "task", "result", "billing_stop_confirmed"), None, id="missing-billing-stop"),
])
def test_real_cli_lost_signal_validation(tmp_path, monkeypatch, capsys, json_output, path, value):
    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task_id, attempt = _external_cli_task(daemon)
        daemon.service.fail_attempt(attempt["attempt_id"], {
            **{key: attempt[key] for key in ("lease_id", "fence", "runtime_epoch")},
            "error": {"message": "ordinary worker failure"},
        }, idempotency_key="ordinary-worker-failure")
        observed = _settlement(daemon, task_id)
        assert observed["state"] == "failed" and observed["settled"] is True
        assert "lost_disposition" not in observed
        original = daemon.task_settlement
        injected = []

        def injected_settlement(requested_id, *, identity):
            response = original(requested_id, identity=identity)
            response["lost_disposition"] = {"event_id": "123", "attempt_id": attempt["attempt_id"],
                                            "reason": "owner clears provider uncertainty"}
            response["task"]["result"] = {"task_id": task_id, "run_id": response["task"]["run_id"],
                "disposition": "lost", "attempt_id": attempt["attempt_id"],
                "reason": "owner clears provider uncertainty", "remote_stop_confirmed": False,
                "billing_stop_confirmed": False}
            missing = path[0] == "missing"
            keys = path[1:] if missing else path
            target = response
            for key in keys[:-1]:
                target = target[key]
            if path == ("valid",):
                pass
            elif missing:
                del target[keys[-1]]
                if keys == ("task", "run_id"):
                    del response["task"]["result"]["run_id"]
            else:
                target[keys[-1]] = value
                # Keep both copies equal for malformed types so rejection
                # proves shape validation as well as cross-record matching.
                if keys == ("lost_disposition", "reason") and value != "other reason":
                    response["task"]["result"]["reason"] = value
                if keys == ("lost_disposition", "attempt_id") and value != "other-attempt":
                    response["task"]["result"]["attempt_id"] = value
                if keys == ("task", "run_id"):
                    response["task"]["result"]["run_id"] = value
            injected.append(requested_id)
            return response

        # Inject at the server response boundary; HTTP, the generated client,
        # owner authorization and the CLI output path remain real.
        monkeypatch.setattr(daemon, "task_settlement", injected_settlement)
        before = list(daemon.service.store.conn.iterdump())
        database_before = daemon.service.store.db_path.read_bytes()
        assert cli.main(["tasks", "clear", task_id] + (["--json"] if json_output else [])) == 0
        output = capsys.readouterr().out
        assert injected == [task_id]
        expected = {"task_id": task_id, "outcome": "already_settled", "state": "failed", "repeated": False}
        if path == ("valid",):
            expected.update(outcome="lost", disposition="lost", reason="owner clears provider uncertainty",
                            remote_stop_confirmed=False, billing_stop_confirmed=False)
        if json_output:
            assert json.loads(output)["outcomes"] == [expected]
        else:
            assert json.loads(output.split("outcomes: ", 1)[1]) == [expected]
        if path != ("valid",):
            assert "lost" not in output
            assert "remote_stop_confirmed" not in output and "billing_stop_confirmed" not in output
        assert not daemon.service.store.conn.execute(
            "SELECT 1 FROM events WHERE task_id=? AND kind='task.abandoned'", (task_id,),
        ).fetchone()
        assert list(daemon.service.store.conn.iterdump()) == before
        assert daemon.service.store.db_path.read_bytes() == database_before
    finally:
        daemon.stop()


@pytest.mark.parametrize("terminal_state", ["succeeded", "failed"])
def test_real_cli_retry_terminal_result_does_not_inherit_old_owner_abandon(tmp_path, monkeypatch, capsys, terminal_state):
    from tests.test_execution_binding_contract import _claim

    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task_id, old_attempt = _external_cli_task(daemon)
        assert cli.main(["tasks", "clear", task_id, "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["outcomes"][0]["outcome"] == "lost"
        lost = _settlement(daemon, task_id)["lost_disposition"]
        assert lost["attempt_id"] == old_attempt["attempt_id"]
        daemon.service.retry_task(task_id, idempotency_key="retry-abandoned-for-cli")
        assert "lost_disposition" not in _settlement(daemon, task_id)
        attempt = _claim(daemon.service, "retry-cli-claim", {
            "kind": "runpod", "pod_id": "cli-pod", "provider_account_ref": "account-a",
        })
        assert attempt["attempt_id"] != old_attempt["attempt_id"]
        body = {key: attempt[key] for key in ("lease_id", "fence", "runtime_epoch")}
        worker_result = {"disposition": "lost", "reason": "ordinary worker result"}
        if terminal_state == "succeeded":
            daemon.service.settle_attempt(attempt["attempt_id"], {
                **body, "outputs": [], "result": worker_result,
            }, idempotency_key="retry-cli-succeeded")
        else:
            daemon.service.fail_attempt(attempt["attempt_id"], {
                **body, "error": worker_result,
            }, idempotency_key="retry-cli-failed")
        observation = _settlement(daemon, task_id)
        assert observation["state"] == terminal_state and observation["settled"] is True
        assert "lost_disposition" not in observation
        before = list(daemon.service.store.conn.iterdump())
        assert cli.main(["tasks", "clear", task_id, "--json"]) == 0
        row = json.loads(capsys.readouterr().out)["outcomes"][0]
        assert row == {"task_id": task_id, "outcome": "already_settled", "state": terminal_state, "repeated": False}
        assert daemon.service.store.conn.execute(
            "SELECT COUNT(*) FROM events WHERE task_id=? AND kind='task.abandoned'", (task_id,),
        ).fetchone()[0] == 1
        assert list(daemon.service.store.conn.iterdump()) == before
    finally:
        daemon.stop()


def test_real_cli_external_lost_is_distinct_from_cancellation_and_retained_on_replay(tmp_path, monkeypatch, capsys):
    from runtime_protocol.lifecycle import _interruption_report
    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        external_id, attempt = _external_cli_task(daemon)
        ordinary = _task(daemon, "ordinary-to-cancel")
        untouched = _task(daemon, "keep-running", capability="clear.keep-running")
        daemon.service.register_executor({"executor_id": "unrelated-worker", "capabilities": ["clear.keep-running"]})
        daemon.service.claim_next({"executor_id": "unrelated-worker", "capability_ids": ["clear.keep-running"],
                                   "runtime_epoch": daemon.service.health()["runtime_epoch"]}, idempotency_key="keep-claim")
        assert cli.main(["tasks", "clear", external_id, ordinary["id"], external_id, "--json"]) == 0
        result = json.loads(capsys.readouterr().out)
        assert [row["outcome"] for row in result["outcomes"]] == ["lost", "settled", "lost"]
        assert result["outcomes"][0]["remote_stop_confirmed"] is False
        assert result["outcomes"][0]["billing_stop_confirmed"] is False
        assert result["outcomes"][1]["state"] == "cancelled"
        assert _settlement(daemon, external_id)["settled"] is True
        assert daemon.service.store.get_task(external_id)["run"]["status"] == "failed"
        assert daemon.service.store.conn.execute("SELECT settled FROM attempts WHERE id=?", (attempt["attempt_id"],)).fetchone()[0] == 1
        blockers = _interruption_report(daemon.service.store.conn)["blockers"]
        assert {row["task_id"] for row in blockers} == {untouched["id"]}
        before = list(daemon.service.store.conn.iterdump())
        assert cli.main(["tasks", "clear", external_id, "--json"]) == 0
        replay = json.loads(capsys.readouterr().out)
        assert replay["outcomes"][0]["outcome"] == "lost"
        assert list(daemon.service.store.conn.iterdump()) == before
    finally:
        daemon.stop()


def test_real_cli_lost_response_retry_observes_durable_lost_without_second_event(tmp_path, monkeypatch, capsys):
    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task_id, _attempt = _external_cli_task(daemon)
        original = daemon.service.abandon_task

        def lose_response(*args, **kwargs):
            original(*args, **kwargs)
            raise OSError("simulated response lost after abandon commit")

        monkeypatch.setattr(daemon.service, "abandon_task", lose_response)
        assert cli.main(["tasks", "clear", task_id, "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["outcomes"][0]["outcome"] == "unresolved"
        assert _settlement(daemon, task_id)["settled"] is True
        monkeypatch.setattr(daemon.service, "abandon_task", original)
        lost = _settlement(daemon, task_id)["lost_disposition"]
        daemon.stop()
        daemon = RuntimeDaemon(_paths.realms_dir / "realm", support_root=_paths.runtime_support, realm_id="realm").start()
        _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
        assert _settlement(daemon, task_id)["lost_disposition"] == lost
        before = list(daemon.service.store.conn.iterdump())
        assert cli.main(["tasks", "clear", task_id, "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["outcomes"][0]["outcome"] == "lost"
        assert daemon.service.store.conn.execute("SELECT COUNT(*) FROM events WHERE task_id=? AND kind='task.abandoned'", (task_id,)).fetchone()[0] == 1
        assert list(daemon.service.store.conn.iterdump()) == before
    finally:
        daemon.stop()


def test_real_cli_abandon_retry_uses_same_generated_client_key(tmp_path, monkeypatch, capsys):
    from astrid_runtime_client import ApiError, WorkspaceClient

    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task_id, _attempt = _external_cli_task(daemon)
        original = WorkspaceClient.abandon_task
        requests = []

        def abandon(client, requested_id, body, *, idempotency_key):
            requests.append((requested_id, body, idempotency_key))
            if len(requests) == 1:
                raise ApiError(0, "transport_error", "simulated lost request before commit")
            return original(client, requested_id, body, idempotency_key=idempotency_key)

        monkeypatch.setattr(WorkspaceClient, "abandon_task", abandon)
        assert cli.main(["tasks", "clear", task_id, "--json"]) == 1
        first = json.loads(capsys.readouterr().out)["outcomes"][0]
        assert first["outcome"] == "unresolved"
        assert "simulated lost request" in first["abandon_error"]
        assert cli.main(["tasks", "clear", task_id, "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["outcomes"][0]["outcome"] == "lost"
        assert len(requests) == 2 and requests[0] == requests[1]
        # Keep the pre-refactor route/body hash so an interrupted old caller's
        # request has the same replay identity after updating Runtime.
        route = f"/v1/control/tasks/{task_id}/abandon"
        expected_key = "tasks-clear-abandon-" + hashlib.sha256(json.dumps(
            [route, requests[0][1]], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        assert requests[0][2] == expected_key
        assert daemon.service.store.conn.execute(
            "SELECT COUNT(*) FROM events WHERE task_id=? AND kind='task.abandoned'", (task_id,),
        ).fetchone()[0] == 1
    finally:
        daemon.stop()


def test_external_clear_refuses_attempt_changed_after_canonical_cancellation(tmp_path, monkeypatch, capsys):
    import copy
    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task_id, _attempt = _external_cli_task(daemon)
        original = daemon.task_settlement
        abandon_calls = []
        observations = 0

        def raced_settlement(requested_id, *, identity):
            nonlocal observations
            value = original(requested_id, identity=identity)
            observations += 1
            if observations >= 2:
                value = copy.deepcopy(value)
                value["task"]["attempt_id"] = "different-new-attempt"
                value["task"]["execution_binding"]["attempt_id"] = "different-new-attempt"
            return value

        def abandon(*args, **kwargs):
            abandon_calls.append((args, kwargs))
            raise AssertionError("changed attempt must not be abandoned")

        monkeypatch.setattr(daemon, "task_settlement", raced_settlement)
        monkeypatch.setattr(daemon.service, "abandon_task", abandon)
        assert cli.main(["tasks", "clear", task_id, "--json"]) == 1
        row = json.loads(capsys.readouterr().out)["outcomes"][0]
        assert row["outcome"] == "unresolved" and "changed" in row["abandon_error"]
        assert abandon_calls == []
        assert daemon.service.store.get_task(task_id)["task"]["waiting_reason"] == "provider_state_unknown"
    finally:
        daemon.stop()


def test_new_canonical_cancel_keeps_lost_terminal_disposition(tmp_path, monkeypatch):
    from astrid_runtime_client import WorkspaceClient
    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task_id, _attempt = _external_cli_task(daemon)
        assert cli.main(["tasks", "clear", task_id, "--json"]) == 0
        events = daemon.service.store.conn.execute("SELECT COUNT(*) FROM events WHERE task_id=?", (task_id,)).fetchone()[0]
        result = WorkspaceClient(daemon.endpoint, daemon.token).cancel_task(task_id, idempotency_key="new-cancel-after-lost")
        assert result["state"] == "failed" and result["result"]["disposition"] == "lost"
        assert daemon.service.store.conn.execute("SELECT COUNT(*) FROM events WHERE task_id=?", (task_id,)).fetchone()[0] == events
        assert daemon.service.store.get_task(task_id)["run"]["status"] == "failed"
    finally:
        daemon.stop()


def test_parser_help_and_exact_ids():
    args = cli.parser().parse_args(["tasks", "clear", "task-a", "task-b", "--json"])
    assert args.command == "tasks"
    assert args.tasks_command == "clear"
    assert args.task_ids == ["task-a", "task-b"]
    assert args.json is True
    with pytest.raises(SystemExit):
        cli.parser().parse_args(["tasks", "clear"])


def test_real_loopback_cancel_duplicate_retry_and_event_idempotency(tmp_path, monkeypatch, capsys):
    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task = _task(daemon)
        assert cli.main(["tasks", "clear", task["id"], task["id"], "--json"]) == 0
        first = json.loads(capsys.readouterr().out)
        assert first["ok"] is True
        assert [row["outcome"] for row in first["outcomes"]] == ["settled", "settled"]
        assert first["outcomes"][1]["repeated"] is True
        assert first["outcomes"][1]["first_occurrence"] == 0
        assert _settlement(daemon, task["id"])["settled"] is True
        assert daemon.service.store.get_task(task["id"])["run"]["status"] == "cancelled"
        events_before = daemon.service.store.conn.execute(
            "SELECT COUNT(*) FROM events WHERE task_id=?", (task["id"],)
        ).fetchone()[0]

        assert cli.main(["tasks", "clear", task["id"], "--json"]) == 0
        retry = json.loads(capsys.readouterr().out)
        assert retry["outcomes"][0]["outcome"] == "already_settled"
        events_after = daemon.service.store.conn.execute(
            "SELECT COUNT(*) FROM events WHERE task_id=?", (task["id"],)
        ).fetchone()[0]
        assert events_after == events_before
    finally:
        daemon.stop()


def test_unknown_mixed_ids_are_deterministic_and_known_task_is_cleared(tmp_path, monkeypatch, capsys):
    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task = _task(daemon)
        assert cli.main(["tasks", "clear", "missing-task", task["id"], "--json"]) == 1
        result = json.loads(capsys.readouterr().out)
        assert [row["outcome"] for row in result["outcomes"]] == ["unknown", "settled"]
        assert _settlement(daemon, task["id"])["settled"] is True
    finally:
        daemon.stop()


def test_unrelated_ordinary_task_remains_a_lifecycle_blocker(tmp_path, monkeypatch, capsys):
    from runtime_protocol.lifecycle import _interruption_report

    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        named = _task(daemon, "clear-this", capability="clear.named")
        unrelated = _task(daemon, "keep-this-running", capability="clear.unrelated")
        daemon.service.register_capability({
            "capability_id": "clear.unrelated",
            "definition_digest": "sha256:" + hashlib.sha256(b"clear.unrelated").hexdigest(),
            "required_resource_keys": ["gpu"],
        })
        daemon.service.register_executor({
            "executor_id": "ordinary-worker", "capabilities": ["clear.unrelated"],
            "max_concurrency": 1, "resource_keys": ["gpu"],
        })
        claim = daemon.service.claim_next({
            "executor_id": "ordinary-worker", "capability_ids": ["clear.unrelated"],
            "runtime_epoch": daemon.service.store._current_runtime_epoch(),
        }, idempotency_key="claim-unrelated")
        assert claim["task_id"] == unrelated["id"]
        daemon.service.store.conn.execute(
            "UPDATE attempts SET lease_expires_at='2000-01-01T00:00:00Z' WHERE id=?",
            (claim["attempt_id"],),
        )
        daemon.service.store.conn.execute(
            "UPDATE tasks SET lease_expires_at='2000-01-01T00:00:00Z' WHERE id=?",
            (unrelated["id"],),
        )
        # Exercise the periodic path deterministically before clearing another
        # task; expiry is not evidence that this executor stopped.
        daemon.service.reap_task_lifetimes()
        assert cli.main(["tasks", "clear", named["id"], "--json"]) == 0
        result = json.loads(capsys.readouterr().out)
        assert result["outcomes"][0]["outcome"] == "settled"
        blockers = _interruption_report(daemon.service.store.conn)["blockers"]
        unrelated_blockers = [row for row in blockers if row["task_id"] == unrelated["id"]]
        assert {row["blocker_kind"] for row in unrelated_blockers} == {
            "running_task", "unsettled_attempt", "unreleased_reservation",
        }
        assert next(row for row in unrelated_blockers if row["blocker_kind"] == "unsettled_attempt")["lease_expired"] is True
        assert daemon.service.store.get_task(unrelated["id"])["task"]["status"] == "running"
        assert daemon.service.store.conn.execute(
            "SELECT settled FROM attempts WHERE id=?", (claim["attempt_id"],)
        ).fetchone()[0] == 0
        reservation = daemon.service.store.conn.execute(
            "SELECT * FROM reservations WHERE task_id=? AND resource_key='gpu'", (unrelated["id"],)
        ).fetchone()
        assert reservation["released_at"] is None
        assert reservation["lease_token"] == claim["lease_id"]
        assert reservation["executor_id"] == "ordinary-worker"
        assert reservation["fence"] == claim["fence"]
    finally:
        daemon.stop()


def test_real_cli_cancellation_preserves_canonical_continuation_containment(tmp_path, monkeypatch, capsys):
    from tests.test_task_continuations import _child, _continuation_body, _setup

    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        project_id, continuation_digest = _setup(daemon.service, "cli-clear-continuation")
        first = _child(daemon.service, project_id, "cli-clear-first")
        second = _child(daemon.service, project_id, "cli-clear-second")
        continuation = daemon.service.create_task(
            _continuation_body(project_id, continuation_digest, [
                first["task"]["id"], second["task"]["id"],
            ])
        )
        assert continuation["task"]["waiting_reason"] == "waiting_for_dependencies"
        assert cli.main(["tasks", "clear", first["task"]["id"], "--json"]) == 0
        result = json.loads(capsys.readouterr().out)
        assert result["outcomes"][0]["outcome"] == "settled"
        assert daemon.service.task(first["task"]["id"])["task"]["status"] == "cancelled"
        assert daemon.service.task(second["task"]["id"])["task"]["status"] == "queued"
        assert daemon.service.task(continuation["task"]["id"])["task"]["waiting_reason"] == "dependency_cancelled"
        assert daemon.service.task(continuation["task"]["id"])["task"]["status"] == "queued"
    finally:
        daemon.stop()


def test_bad_owner_credential_preflights_all_ids_before_any_cancel(tmp_path, monkeypatch, capsys):
    paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task_a = _task(daemon, "task-a", capability="clear.a")
        task_b = _task(daemon, "task-b", capability="clear.b")
        (paths.runtime_support / "credentials" / "owner.token").write_text("not-an-owner", encoding="utf-8")
        assert cli.main(["tasks", "clear", task_a["id"], task_b["id"], "--json"]) == 1
        result = json.loads(capsys.readouterr().out)
        assert all(row["outcome"] == "failed" for row in result["outcomes"])
        assert daemon.service.task(task_a["id"])["task"]["status"] == "queued"
        assert daemon.service.task(task_b["id"])["task"]["status"] == "queued"
    finally:
        daemon.stop()


@pytest.mark.parametrize("credential", ["owner\nbad", "owner\u00e9"])
def test_malformed_credential_bytes_fail_without_exposing_them_or_cancelling(tmp_path, monkeypatch, capsys, credential):
    paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task = _task(daemon)
        (paths.runtime_support / "credentials" / "owner.token").write_text(credential, encoding="utf-8")
        assert cli.main(["tasks", "clear", task["id"], "--json"]) == 1
        output = capsys.readouterr().out
        assert credential not in output
        assert "malformed" in output
        result = json.loads(output)
        assert result["outcomes"][0]["outcome"] == "failed"
        assert daemon.service.task(task["id"])["task"]["status"] == "queued"
    finally:
        daemon.stop()


def test_missing_owner_credential_fails_all_ids_before_mutation(tmp_path, monkeypatch, capsys):
    paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task = _task(daemon)
        (paths.runtime_support / "credentials" / "owner.token").unlink()
        assert cli.main(["tasks", "clear", task["id"], "missing", "--json"]) == 1
        result = json.loads(capsys.readouterr().out)
        assert all(row["outcome"] == "failed" for row in result["outcomes"])
        assert daemon.service.task(task["id"])["task"]["status"] == "queued"
    finally:
        daemon.stop()


def test_real_cli_missing_generated_client_reports_every_input(tmp_path, monkeypatch, capsys):
    import sys

    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task = _task(daemon)
        before = list(daemon.service.store.conn.iterdump())
        monkeypatch.setitem(sys.modules, "astrid_runtime_client", None)
        assert cli.main(["tasks", "clear", task["id"], task["id"], "--json"]) == 1
        result = json.loads(capsys.readouterr().out)
        assert [row["outcome"] for row in result["outcomes"]] == ["failed", "failed"]
        assert "generated workspace client is unavailable" in result["outcomes"][0]["error"]
        assert result["outcomes"][1]["repeated"] is True
        assert list(daemon.service.store.conn.iterdump()) == before
    finally:
        daemon.stop()


def test_real_cli_missing_generated_method_fails_without_transport_fallback(tmp_path, monkeypatch, capsys):
    _paths, daemon = _live_owner(tmp_path, monkeypatch)
    try:
        task = _task(daemon)
        calls = []

        class OutdatedClient:
            def cancel_task(self, *args, **kwargs):
                calls.append((args, kwargs))

        monkeypatch.setattr(cli, "_client", lambda _: OutdatedClient())
        before = list(daemon.service.store.conn.iterdump())
        assert cli.main(["tasks", "clear", task["id"], "missing", "--json"]) == 1
        result = json.loads(capsys.readouterr().out)
        assert [row["outcome"] for row in result["outcomes"]] == ["failed", "failed"]
        assert calls == []
        assert list(daemon.service.store.conn.iterdump()) == before
    finally:
        daemon.stop()


def test_no_owner_discovery_does_not_start_runtime_or_mutate(tmp_path, monkeypatch, capsys):
    paths = RuntimePaths.sandbox(tmp_path / "home")
    paths.ensure_support_dirs()
    monkeypatch.setattr(cli, "_paths", lambda _args: paths)
    assert cli.main(["tasks", "clear", "wanted", "wanted", "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert [row["outcome"] for row in result["outcomes"]] == ["failed", "failed"]
    assert result["outcomes"][1]["repeated"] is True
    assert not paths.discovery_path.exists()


@pytest.fixture
def clear_paths(tmp_path):
    paths = RuntimePaths.sandbox(tmp_path / "home")
    paths.ensure_support_dirs()
    paths.discovery_path.write_text(json.dumps({"endpoint": "http://127.0.0.1:1"}))
    return paths


def test_control_preflight_completes_for_every_unique_id_before_cancel(clear_paths):
    from astrid_runtime.task_clear import clear_tasks
    from astrid_runtime_client import ApiError

    calls = []

    class Client:
        def cancel_task(self, task_id, **kwargs):
            calls.append(("cancel", task_id))

        def get_task_settlement(self, task_id):
            calls.append(("settlement", task_id))
            if task_id == "missing":
                raise ApiError(404, "not_found", "unknown")
            return {"task_id": task_id, "state": "queued", "settled": False, "blockers": [],
                    "task": {"task_id": task_id, "state": "queued", "version": 1}}

    result = clear_tasks(clear_paths, ["one", "missing", "one"], credential_reader=lambda _: "owner",
                         client_factory=lambda _: Client())
    first_cancel = next(i for i, item in enumerate(calls) if item[0] == "cancel")
    assert calls[:first_cancel] == [("settlement", "one"), ("settlement", "missing")]
    assert result["ok"] is False
    assert [row["outcome"] for row in result["outcomes"]] == ["unresolved", "unknown", "unresolved"]


def test_terminal_state_without_owner_settlement_proof_is_not_success(clear_paths):
    from astrid_runtime.task_clear import clear_tasks

    calls = []

    class Client:
        def cancel_task(self, task_id, **kwargs):
            calls.append(("cancel", task_id))

        def get_task_settlement(self, task_id):
            calls.append(("settlement", task_id))
            return {"task_id": task_id, "state": "cancelled", "settled": False,
                    "blockers": [{"task_id": task_id, "blocker_kind": "unsettled_attempt"}],
                    "task": {"task_id": task_id, "state": "cancelled", "version": 3}}

    result = clear_tasks(clear_paths, ["terminal-unsettled"],
                         credential_reader=lambda _: "owner", client_factory=lambda _: Client())
    assert result["ok"] is False
    assert result["outcomes"][0]["outcome"] == "unresolved"
    assert result["outcomes"][0]["state"] == "cancelled"
    assert not any(item[0] == "cancel" for item in calls)


def test_active_local_worker_handoff_is_exact_and_never_called_when_already_settled(clear_paths):
    from astrid_runtime.task_clear import clear_tasks

    calls = []
    execution_binding = {
        "executor_id": "astrid-pack-host", "executor_incarnation": "inc",
        "verification": {"evidence_digest": "digest"},
    }
    settled = set()

    class Client:
        def cancel_task(self, task_id, **kwargs):
            calls.append(("cancel", task_id))

        def get_local_worker_generation(self):
            return {"executor_incarnation": "inc", "evidence_digest": "digest", "state": "active"}

        def relinquish_local_worker(self, incarnation, evidence, *, expected_task_ids):
            calls.append(("relinquish", incarnation, evidence, expected_task_ids))
            settled.update(expected_task_ids)
            return {"state": "relinquished"}

        def get_task_settlement(self, task_id):
            return {"task_id": task_id, "state": "cancelled", "settled": task_id in settled,
                    "blockers": [], "task": {"task_id": task_id, "state": "running", "version": 2,
                                               "execution_binding": execution_binding}}

    client = Client()
    for _ in range(2):
        result = clear_tasks(clear_paths, ["named", "other", "named"], credential_reader=lambda _: "owner",
                             client_factory=lambda _: client)
        assert result["ok"] is True
    assert [entry for entry in calls if entry[0] == "relinquish"] == [
        ("relinquish", "inc", "digest", ["named", "other"]),
    ]


@pytest.mark.parametrize("details", [
    {"required_task_ids": ["other-worker-task"]},
    {"required_task_ids": ["other-worker-task"], "details": {"diagnostic": "preserve nested detail"}},
])
def test_unrelated_named_blocker_makes_exact_worker_handoff_refuse(clear_paths, details):
    from astrid_runtime.task_clear import clear_tasks
    from astrid_runtime_client import ApiError

    execution_binding = {
        "executor_id": "astrid-pack-host", "executor_incarnation": "inc",
        "verification": {"evidence_digest": "digest"},
    }

    class Client:
        def cancel_task(self, task_id, **_kwargs):
            pass

        def get_local_worker_generation(self):
            return {"executor_incarnation": "inc", "evidence_digest": "digest", "state": "active"}

        def relinquish_local_worker(self, incarnation, evidence, *, expected_task_ids):
            raise ApiError(409, "conflict", "local Worker has unlisted outstanding tasks", details=details)

        def get_task_settlement(self, task_id):
            return {"task_id": task_id, "state": "cancel_requested", "settled": False,
                    "blockers": [{"task_id": task_id, "blocker_kind": "unsettled_attempt"}],
                    "task": {"task_id": task_id, "state": "running", "version": 1,
                             "execution_binding": execution_binding}}

    result = clear_tasks(clear_paths, ["named"],
                         credential_reader=lambda _: "owner", client_factory=lambda _: Client())
    assert result["ok"] is False
    assert result["outcomes"][0]["outcome"] == "unresolved"
    assert "unlisted outstanding" in result["outcomes"][0]["worker_handoff_error"]
    assert result["outcomes"][0]["worker_handoff_details"] == details


def _cli_paths_for_daemon(tmp_path, monkeypatch, daemon):
    paths = RuntimePaths.sandbox(tmp_path / "cli-home")
    paths.ensure_support_dirs()
    (paths.runtime_support / "credentials").mkdir(parents=True, exist_ok=True)
    (paths.runtime_support / "credentials" / "owner.token").write_text(daemon.token, encoding="utf-8")
    paths.discovery_path.write_text(json.dumps({"endpoint": daemon.endpoint}), encoding="utf-8")
    monkeypatch.setattr(cli, "_paths", lambda _args: paths)
    return paths


def test_real_host_only_worker_task_is_cancelled_acknowledged_and_settled(tmp_path, monkeypatch, capsys):
    from tests.test_local_worker_handover import (
        _assert_owned_cancel_finalized, _daemon as worker_daemon, _launch, _owned_cancel_claim,
    )

    daemon, preparer, _proxy, workspace_uuid = worker_daemon(tmp_path / "worker", host_only=True)
    try:
        _launch(daemon, workspace_uuid)
        task_id, attempt = _owned_cancel_claim(daemon, key="clear-worker-task", cancel=False)
        _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
        assert cli.main(["tasks", "clear", task_id, "--json"]) == 0
        result = json.loads(capsys.readouterr().out)
        assert result["outcomes"][0]["outcome"] == "settled"
        assert result["outcomes"][0]["worker_relinquished"] is True
        _assert_owned_cancel_finalized(daemon, task_id, attempt)
        assert preparer.events.count("stop_owned") == 1
        assert daemon._local_relinquish_state()["state"] == "complete"
    finally:
        daemon.stop()


def test_dead_host_clear_keeps_expired_local_attempt_without_stop_proof(tmp_path, monkeypatch, capsys):
    """Characterize the open requirement, without inventing a shutdown ACK.

    Admission/control use the existing host-only fixture. A real retained
    child models host death. Expired-lease capture refuses even before the
    production stop authority. This is not an installed pack-host E2E test.
    """
    import subprocess
    import sys
    from runtime_protocol.local_execution_supervisor import RetainedProcess
    from tests.test_local_worker_handover import _daemon as worker_daemon, _launch, _owned_cancel_claim

    daemon, preparer, _proxy, workspace_uuid = worker_daemon(tmp_path / "worker", host_only=True)
    host = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(60)"])
    retained = RetainedProcess(host)
    try:
        _launch(daemon, workspace_uuid)
        task_id, attempt = _owned_cancel_claim(daemon, key="dead-host-clear", cancel=False)
        host.kill()
        retained.wait(5)
        conn = daemon.service.store.conn
        conn.execute("UPDATE attempts SET lease_expires_at='2000-01-01T00:00:00Z' WHERE id=?",
                     (attempt["attempt_id"],))
        conn.execute("UPDATE tasks SET lease_expires_at='2000-01-01T00:00:00Z' WHERE id=?", (task_id,))
        daemon.service.reap_task_lifetimes()
        daemon.service.cancel_task_canonical(task_id, {}, idempotency_key="dead-host-cancel")
        _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
        exit_code = cli.main(["tasks", "clear", task_id, "--json"])
        result = json.loads(capsys.readouterr().out)
        row = result["outcomes"][0]
        assert exit_code == 1 and row["outcome"] == "unresolved"
        assert "lease was not live at capture" in row["worker_handoff_error"]
        assert "stop_owned" not in preparer.events
        assert row["state"] == "cancel_requested"
        assert conn.execute("SELECT settled FROM attempts WHERE id=?",
                            (attempt["attempt_id"],)).fetchone()[0] == 0
        from runtime_protocol.lifecycle import _interruption_report
        blockers = _interruption_report(conn)["blockers"]
        assert {item["blocker_kind"] for item in blockers if item["task_id"] == task_id} >= {
            "cancel_requested_task", "unsettled_attempt", "unreleased_reservation"}
    finally:
        if retained.exit_code is None:
            host.kill()
            retained.wait(5)
        daemon.stop()


def test_real_worker_handoff_refuses_unnamed_worker_task_and_keeps_it_running(tmp_path, monkeypatch, capsys):
    from tests.test_local_worker_handover import _daemon as worker_daemon, _launch, _owned_cancel_claim
    daemon, preparer, _proxy, workspace_uuid = worker_daemon(tmp_path / "worker", host_only=True)
    try:
        _launch(daemon, workspace_uuid)
        named_id, _attempt = _owned_cancel_claim(daemon, key="clear-named", cancel=False)
        unnamed_id, _unnamed_attempt = _owned_cancel_claim(
            daemon, key="clear-unnamed", cancel=False, resource_key="cpu2",
        )
        _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
        assert cli.main(["tasks", "clear", named_id, "--json"]) == 1
        result = json.loads(capsys.readouterr().out)
        row = result["outcomes"][0]
        assert row["outcome"] == "unresolved"
        assert "unlisted outstanding tasks" in row["worker_handoff_error"]
        assert row["worker_handoff_details"]["required_task_ids"] == [unnamed_id]
        assert daemon.service.task(unnamed_id)["task"]["status"] == "running"
        assert preparer.events.count("stop_owned") == 0
    finally:
        daemon.stop()


def test_stop_unknown_worker_clear_retries_exact_generation_and_settles(tmp_path, monkeypatch, capsys):
    from tests.test_local_worker_handover import (
        _assert_owned_cancel_finalized, _daemon as worker_daemon, _launch, _owned_cancel_claim,
    )

    daemon, preparer, _proxy, workspace_uuid = worker_daemon(tmp_path / "worker", host_only=True)
    try:
        _launch(daemon, workspace_uuid)
        task_id, attempt = _owned_cancel_claim(daemon, key="clear-stop-unknown", cancel=False)
        _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
        preparer.fail_stop = True
        assert cli.main(["tasks", "clear", task_id, "--json"]) == 1
        first = json.loads(capsys.readouterr().out)
        assert first["outcomes"][0]["outcome"] == "unresolved"
        assert daemon.service.task(task_id)["task"]["status"] == "cancel_requested"
        assert daemon._local_relinquish_state()["state"] == "stop_unknown"

        preparer.fail_stop = False
        assert cli.main(["tasks", "clear", task_id, "--json"]) == 0
        retry = json.loads(capsys.readouterr().out)
        assert retry["outcomes"][0]["outcome"] == "settled"
        assert retry["outcomes"][0]["worker_relinquished"] is True
        assert daemon._local_relinquish_state()["state"] == "complete"
        _assert_owned_cancel_finalized(daemon, task_id, attempt)
        assert preparer.events.count("stop_owned") == 2
    finally:
        preparer.fail_stop = False
        daemon.stop()


def test_stopped_after_settlement_retry_replays_same_worker_task_set(tmp_path, monkeypatch, capsys):
    from tests.test_local_worker_handover import (
        _assert_owned_cancel_finalized, _daemon as worker_daemon, _launch, _owned_cancel_claim,
    )

    daemon, preparer, _proxy, workspace_uuid = worker_daemon(tmp_path / "worker", host_only=True)
    original_write = daemon._write_local_relinquish
    fail_complete_once = {"value": True}

    def fail_after_settlement(checkpoint):
        if checkpoint.get("state") == "complete" and fail_complete_once["value"]:
            fail_complete_once["value"] = False
            raise OSError("simulated lost completion response after settlement")
        return original_write(checkpoint)

    daemon._write_local_relinquish = fail_after_settlement
    try:
        _launch(daemon, workspace_uuid)
        task_id, attempt = _owned_cancel_claim(daemon, key="clear-stopped-retry", cancel=False)
        _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
        assert cli.main(["tasks", "clear", task_id, "--json"]) == 1
        first = json.loads(capsys.readouterr().out)
        assert first["outcomes"][0]["outcome"] == "unresolved"
        assert _settlement(daemon, task_id)["settled"] is True
        assert daemon._local_relinquish_state()["state"] == "stopped"
        stop_calls = preparer.events.count("stop_owned")

        assert cli.main(["tasks", "clear", task_id, "--json"]) == 0
        retry = json.loads(capsys.readouterr().out)
        assert retry["outcomes"][0]["outcome"] == "already_settled"
        assert daemon._local_relinquish_state()["state"] == "complete"
        assert preparer.events.count("stop_owned") == stop_calls
        _assert_owned_cancel_finalized(daemon, task_id, attempt)
    finally:
        daemon.stop()


def test_owner_confirm_expired_local_attempt_and_hints(tmp_path, monkeypatch, capsys):
    from tests.test_local_worker_handover import (
        _daemon as worker_daemon, _launch, _owned_cancel_claim, _assert_owned_cancel_finalized,
    )
    import subprocess
    import sys
    import copy
    from dataclasses import replace
    from runtime_protocol import platform
    from runtime_protocol.lifecycle import inspect_interruption_state
    daemon, preparer, _, workspace_uuid = worker_daemon(tmp_path / 'worker', host_only=True)
    host = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(60)'], start_new_session=True)
    try:
        identity = platform.process_identity(host.pid)
        observation = preparer.observation
        custody = copy.deepcopy(observation.custody_capabilities)
        custody['host']['target'].update(pid=host.pid, birth_id=identity['birth_id'])
        observation = replace(observation, host=replace(observation.host,
            pid=host.pid, birth_id=identity['birth_id'], process_group=host.pid, session_id=host.pid), custody_capabilities=custody)
        preparer.observation = daemon.local_worker_inspector.observation = observation
        _launch(daemon, workspace_uuid)
        task_id, attempt = _owned_cancel_claim(daemon, cancel=False)
        _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
        conn = daemon.service.store.conn
        assert not _settlement(daemon, task_id)['task'].get('stuck')
        host.kill()
        host.wait(timeout=5)
        conn.execute("UPDATE attempts SET lease_expires_at='2000-01-01T00:00:00Z' WHERE id=?", (attempt['attempt_id'],))
        conn.execute("UPDATE tasks SET lease_expires_at='2000-01-01T00:00:00Z' WHERE id=?", (task_id,))
        conn.execute("UPDATE reservations SET lease_expires_at='2000-01-01T00:00:00Z' WHERE task_id=?", (task_id,))
        daemon.service.reap_task_lifetimes()
        daemon.service.cancel_task_canonical(task_id, {}, idempotency_key='dead-host-owner-cancel')
        report = inspect_interruption_state(daemon.root, support_root=daemon.support_root)
        assert '--confirm-stopped ' + task_id in report['message']
        stuck = _settlement(daemon, task_id)['task']['stuck']
        assert stuck['attempt_id'] == attempt['attempt_id']
        assert cli.main(['tasks', 'clear', task_id, '--json']) == 1
        unresolved = json.loads(capsys.readouterr().out)['outcomes'][0]
        assert '--confirm-stopped ' + task_id in unresolved['stuck']['hint']
        assert unresolved['stuck']['attempt_id'] == stuck['attempt_id']
        assert 'cannot prove' in unresolved['stop_explanation']
        from astrid_runtime.bootstrap import restart, BootstrapConfig, BootstrapError
        from tests.test_bootstrap import FakeBoundary, PROFILE
        restart_paths = RuntimePaths.sandbox(tmp_path / 'restart-home')
        restart_paths.ensure_support_dirs()
        restart_paths.catalog_path.write_text(json.dumps({'version': 1, 'selected_realm_id': workspace_uuid,
            'realms': [{'realm_id': workspace_uuid, 'display_name': 'Fixture', 'data_root': str(daemon.root)}],
            'source_profiles': {}}))
        boundary = FakeBoundary()
        config = BootstrapConfig(source_profile=PROFILE)
        with pytest.raises(BootstrapError, match='busy'):
            restart(restart_paths, boundary, config)
        assert cli.main(['tasks', 'clear', '--confirm-stopped', task_id, '--json']) == 0
        result = json.loads(capsys.readouterr().out)
        assert result['ok']
        _assert_owned_cancel_finalized(daemon, task_id, attempt)
        assertion = _settlement(daemon, task_id)['task']['result']['owner_stop_assertion']
        assert assertion['attempt_id'] == attempt['attempt_id']
        assert assertion['cli_identity'] and assertion['confirmed_at']
        assert inspect_interruption_state(daemon.root, support_root=daemon.support_root)['safe']
        assert cli.main(['tasks', 'clear', '--confirm-stopped', task_id, '--json']) == 0
        capsys.readouterr()
        assert 'stop_owned' not in preparer.events
        daemon.stop()
        monkeypatch.setenv('ASTRID_INSTALL_RELEASE', '0')
        monkeypatch.setenv('ASTRID_INSTALL_MANAGED_BY', '')
        assert restart(restart_paths, boundary, config).status == 'restarted'
    finally:
        if host.poll() is None:
            host.kill()
            host.wait(timeout=5)
        daemon.stop()


@pytest.mark.parametrize('condition', ['live_lease', 'grace', 'alive', 'unobservable', 'remote', 'external'])
def test_confirm_stopped_refuses_ineligible_tasks_without_hint(tmp_path, monkeypatch, capsys, condition):
    from datetime import datetime, timezone, timedelta
    from tests.test_local_worker_handover import _daemon as worker_daemon, _launch, _owned_cancel_claim
    from runtime_protocol import platform
    from runtime_protocol.lifecycle import inspect_interruption_state
    daemon, _, _, workspace_uuid = worker_daemon(tmp_path / 'worker', host_only=True)
    try:
        _launch(daemon, workspace_uuid)
        task_id, attempt = _owned_cancel_claim(daemon, cancel=False)
        _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
        receipt = daemon.credentials.actor_metadata('astrid-pack-host')['local_launch_receipt']
        conn = daemon.service.store.conn
        seconds = 60 if condition == 'live_lease' else -60 if condition == 'grace' else -600
        deadline = (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()
        conn.execute('UPDATE tasks SET lease_expires_at=? WHERE id=?', (deadline, task_id))
        conn.execute('UPDATE attempts SET lease_expires_at=? WHERE id=?', (deadline, attempt['attempt_id']))
        conn.execute('UPDATE reservations SET lease_expires_at=? WHERE task_id=?', (deadline, task_id))
        monkeypatch.setattr(platform, 'process_identity', lambda pid: None)
        if condition == 'alive':
            monkeypatch.setattr(platform, 'process_identity', lambda pid: receipt['host'])
        if condition == 'unobservable':
            def unknown(pid):
                raise PermissionError('cannot inspect')
            monkeypatch.setattr(platform, 'process_identity', unknown)
        if condition in {'remote', 'external'}:
            binding = json.loads(conn.execute('SELECT resolved_target_json FROM execution_bindings WHERE task_id=?', (task_id,)).fetchone()[0])
            if condition == 'remote':
                binding['actual'] = {'kind': 'pod', 'id': 'remote-pod'}
                conn.execute('UPDATE execution_bindings SET resolved_target_json=? WHERE task_id=?', (json.dumps(binding), task_id))
            else:
                conn.execute("UPDATE tasks SET executor_id='external' WHERE id=?", (task_id,))
        assert not _settlement(daemon, task_id)['task'].get('stuck')
        assert '--confirm-stopped' not in inspect_interruption_state(daemon.root, support_root=daemon.support_root)['message']
        assert cli.main(['tasks', 'clear', '--confirm-stopped', task_id, '--json']) == 1
        result = json.loads(capsys.readouterr().out)['outcomes'][0]
        assert result['outcome'] == 'failed'
        assert 'stuck' not in result
        assert conn.execute('SELECT settled FROM attempts WHERE id=?', (attempt['attempt_id'],)).fetchone()[0] == 0
        assert not daemon._local_relinquish_state()
    finally:
        daemon.stop()


@pytest.mark.parametrize('changed', ['fence', 'attempt_id', 'executor_incarnation'])
def test_confirm_capture_rejects_changed_observation(tmp_path, monkeypatch, changed):
    from tests.test_local_worker_handover import _daemon as worker_daemon, _launch, _owned_cancel_claim, OWNER
    from runtime_protocol import platform
    from runtime_protocol.errors import ConflictError
    daemon, _, _, workspace_uuid = worker_daemon(tmp_path / 'worker', host_only=True)
    try:
        _launch(daemon, workspace_uuid)
        task_id, attempt = _owned_cancel_claim(daemon)
        conn = daemon.service.store.conn
        conn.execute("UPDATE attempts SET lease_expires_at='2000-01-01T00:00:00Z' WHERE id=?", (attempt['attempt_id'],))
        conn.execute("UPDATE tasks SET lease_expires_at='2000-01-01T00:00:00Z' WHERE id=?", (task_id,))
        conn.execute("UPDATE reservations SET lease_expires_at='2000-01-01T00:00:00Z' WHERE task_id=?", (task_id,))
        monkeypatch.setattr(platform, 'process_identity', lambda pid: None)
        marker = _settlement(daemon, task_id)['task']['stuck']
        observed = {k: v for k, v in marker.items() if k not in {'hint', 'expired_seconds'}}
        observed[changed] = 'changed' if changed != 'fence' else observed['fence'] + 1
        with pytest.raises(ConflictError, match='changed'):
            daemon.confirm_task_stopped(task_id, {'expected': observed, 'cli_identity': {'command': 'test'}}, identity=OWNER)
        assert not daemon._local_relinquish_state()
        assert conn.execute('SELECT settled FROM attempts WHERE id=?', (attempt['attempt_id'],)).fetchone()[0] == 0
    finally:
        daemon.stop()


@pytest.mark.parametrize('failure_phase', ['before_settlement', 'after_settlement'])
def test_confirm_assertion_is_durable_and_replays_after_interruption(tmp_path, monkeypatch, capsys, failure_phase):
    from tests.test_local_worker_handover import _daemon as worker_daemon, _launch, _owned_cancel_claim, _assert_owned_cancel_finalized
    from runtime_protocol import platform
    daemon, _, _, workspace_uuid = worker_daemon(tmp_path / 'worker', host_only=True)
    try:
        _launch(daemon, workspace_uuid)
        task_id, attempt = _owned_cancel_claim(daemon)
        store = daemon.service.store
        for table, key, value in [('tasks', 'id', task_id), ('attempts', 'id', attempt['attempt_id']), ('reservations', 'task_id', task_id)]:
            store.conn.execute(f"UPDATE {table} SET lease_expires_at='2000-01-01T00:00:00Z' WHERE {key}=?", (value,))
        monkeypatch.setattr(platform, 'process_identity', lambda pid: None)
        _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
        original = store._finalize_owned_local_cancellations
        def interrupted(captured, proof):
            if failure_phase == 'after_settlement':
                original(captured, proof)
            raise OSError('simulated response loss')
        monkeypatch.setattr(store, '_finalize_owned_local_cancellations', interrupted)
        assert cli.main(['tasks', 'clear', '--confirm-stopped', task_id, '--json']) == 1
        capsys.readouterr()
        event = store.conn.execute("SELECT payload_json FROM events WHERE task_id=? AND kind='task.owner_stop_confirmed'", (task_id,)).fetchone()
        assertion = json.loads(event[0])['proof']['assertions'][task_id]
        assert assertion['attempt_id'] == attempt['attempt_id']
        monkeypatch.setattr(store, '_finalize_owned_local_cancellations', original)
        if failure_phase == 'before_settlement':
            daemon.stop()
            daemon, _, _, _ = worker_daemon(tmp_path / 'worker', host_only=True)
            store = daemon.service.store
            _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
            assert _settlement(daemon, task_id)['settled'] is False
        assert cli.main(['tasks', 'clear', '--confirm-stopped', task_id, '--json']) == 0
        capsys.readouterr()
        _assert_owned_cancel_finalized(daemon, task_id, attempt)
        assert _settlement(daemon, task_id)['task']['result']['owner_stop_assertion'] == assertion
        assert store.conn.execute("SELECT COUNT(*) FROM events WHERE task_id=? AND kind='task.owner_stop_confirmed'", (task_id,)).fetchone()[0] == 1
    finally:
        daemon.stop()


def test_identity_refusal_payload_exposes_only_runtime_stuck_judgement(tmp_path, monkeypatch):
    from dataclasses import replace
    from tests.test_local_worker_handover import _daemon as worker_daemon, _launch, _owned_cancel_claim
    from astrid_runtime.bootstrap import _validated_matching_owner_identity, BootstrapError, SourceProfile
    from runtime_protocol import platform
    daemon, _, _, workspace_uuid = worker_daemon(tmp_path / 'worker', host_only=True)
    try:
        _launch(daemon, workspace_uuid)
        task_id, attempt = _owned_cancel_claim(daemon)
        paths = _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
        paths = replace(paths, runtime_support=daemon.support_root)
        paths.catalog_path.write_text(json.dumps({'version': 1, 'selected_realm_id': workspace_uuid,
            'realms': [{'realm_id': workspace_uuid, 'display_name': 'Fixture', 'data_root': str(daemon.root)}],
            'source_profiles': {}}))
        def refusal():
            with pytest.raises(BootstrapError) as caught:
                _validated_matching_owner_identity({'runtime_instance_id': 'instance',
                    'identity': {'release': 1, 'managed_by': None}}, instance_id='instance',
                    requested_identity={'release': 2, 'managed_by': None},
                    source=SourceProfile(profile='astrid', runtime_checkout=str(tmp_path),
                                         source_checkout=str(tmp_path)), paths=paths)
            return caught.value.details
        assert 'stuck_tasks' not in refusal()
        conn = daemon.service.store.conn
        conn.execute("UPDATE tasks SET lease_expires_at='2000-01-01T00:00:00Z' WHERE id=?", (task_id,))
        conn.execute("UPDATE attempts SET lease_expires_at='2000-01-01T00:00:00Z' WHERE id=?", (attempt['attempt_id'],))
        conn.execute("UPDATE reservations SET lease_expires_at='2000-01-01T00:00:00Z' WHERE task_id=?", (task_id,))
        conn.execute("UPDATE reservations SET lease_expires_at='2000-01-01T00:00:00Z' WHERE task_id=?", (task_id,))
        monkeypatch.setattr(platform, 'process_identity', lambda pid: None)
        marker = refusal()['stuck_tasks'][task_id]
        assert '--confirm-stopped ' + task_id in marker['hint']
        assert marker['attempt_id'] == _settlement(daemon, task_id)['task']['stuck']['attempt_id']
    finally:
        daemon.stop()


@pytest.mark.parametrize('previous_stop_unknown', [False, True])
def test_expired_owner_confirmation_survives_runtime_boot(tmp_path, monkeypatch, capsys, previous_stop_unknown):
    from tests.test_local_worker_handover import _daemon as worker_daemon, _launch, _owned_cancel_claim, _assert_owned_cancel_finalized
    from runtime_protocol import platform
    daemon, preparer, _, workspace_uuid = worker_daemon(tmp_path / 'worker', host_only=True)
    try:
        _launch(daemon, workspace_uuid)
        task_id, attempt = _owned_cancel_claim(daemon)
        _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
        if previous_stop_unknown:
            preparer.fail_stop = True
            assert cli.main(['tasks', 'clear', task_id, '--json']) == 1
            capsys.readouterr()
            assert daemon._local_relinquish_state()['state'] == 'stop_unknown'
            preparer.fail_stop = False
        conn = daemon.service.store.conn
        for table in ['tasks', 'attempts', 'reservations']:
            key, value = ('id', attempt['attempt_id']) if table == 'attempts' else ('id', task_id) if table == 'tasks' else ('task_id', task_id)
            conn.execute(f"UPDATE {table} SET lease_expires_at='2000-01-01T00:00:00Z' WHERE {key}=?", (value,))
        daemon.stop()
        daemon, _, _, _ = worker_daemon(tmp_path / 'worker', host_only=True)
        assert daemon.service.store._current_runtime_epoch() > attempt['runtime_epoch']
        assert _settlement(daemon, task_id)['settled'] is False
        _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
        monkeypatch.setattr(platform, 'process_identity', lambda pid: None)
        assert cli.main(['tasks', 'clear', '--confirm-stopped', task_id, '--json']) == 0
        capsys.readouterr()
        _assert_owned_cancel_finalized(daemon, task_id, attempt)
    finally:
        daemon.stop()


def test_owner_confirmation_keeps_newer_worker_and_unnamed_attempt(tmp_path, monkeypatch, capsys):
    from tests.test_local_worker_handover import _daemon as worker_daemon, _launch, _owned_cancel_claim, _assert_owned_cancel_finalized
    from runtime_protocol import platform
    daemon, _, _, workspace_uuid = worker_daemon(tmp_path / 'worker', host_only=True)
    try:
        _launch(daemon, workspace_uuid)
        named, attempt = _owned_cancel_claim(daemon)
        other, other_attempt = _owned_cancel_claim(daemon, key='unlisted', resource_key='cpu2', cancel=False)
        conn = daemon.service.store.conn
        for table, key, value in [('tasks', 'id', named), ('attempts', 'id', attempt['attempt_id']), ('reservations', 'task_id', named)]:
            conn.execute(f"UPDATE {table} SET lease_expires_at='2000-01-01T00:00:00Z' WHERE {key}=?", (value,))
        # The current credential can belong to a newer host. Confirmation of
        # this exact old generation must neither fence nor revoke that actor.
        binding = json.loads(conn.execute('SELECT resolved_target_json FROM execution_bindings WHERE task_id=?', (named,)).fetchone()[0])
        binding['executor_incarnation'] = 'departed-host'
        conn.execute('UPDATE execution_bindings SET resolved_target_json=? WHERE task_id=?', (json.dumps(binding), named))
        credential_files = {path: path.read_bytes() for path in daemon.credentials._paths('astrid-pack-host')}
        _cli_paths_for_daemon(tmp_path, monkeypatch, daemon)
        assert cli.main(['tasks', 'clear', '--confirm-stopped', named, '--json']) == 0
        capsys.readouterr()
        _assert_owned_cancel_finalized(daemon, named, attempt)
        assert daemon.service.store.get_task(other)['task']['status'] == 'running'
        assert conn.execute('SELECT settled FROM attempts WHERE id=?', (other_attempt['attempt_id'],)).fetchone()[0] == 0
        assert credential_files == {path: path.read_bytes() for path in credential_files}
    finally:
        daemon.stop()
