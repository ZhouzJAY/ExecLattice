import asyncio
import base64
import hashlib
import json
import os
from threading import Event
from types import SimpleNamespace
from urllib.parse import urlsplit
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from execlattice.client import APIError, ControllerClient
from execlattice.controller import create_app
from execlattice import executors
from execlattice.execution_outcome import public_task_receipt
from execlattice.lan_sdk import LanReceiptLookup, LanSdkError, LanSession
from execlattice.mcp_adapter import create_mcp
from execlattice.protocol import FILE_SHA256_WORKER_HINT, FILE_SHA256_WORKER_UNSUPPORTED, MAX_FILE_SHA256_BYTES
from execlattice.store import Store

ADMIN = {"Authorization": "Bearer " + "a" * 40}
AGENT = {"Authorization": "Bearer " + "b" * 40}
OWNER = "c" * 32
OTHER_OWNER = "d" * 32
SESSION = {"version": 1, "instance_id": "e" * 32}
OPERATION_KEY = "agent-" + "f" * 64


def capabilities(owner=OWNER, *, mode="full", file_actions=None):
    command = {
        "executor_type": "command",
        "available": True,
        "actions": ["run"],
        "profiles": ["proof"],
        "worker_session": SESSION,
    }
    if owner is not None:
        command["execution_identity"] = {"version": 1, "owner_id": owner}
    actions = ["list", "search", "read"]
    if mode == "full":
        actions.append("write")
    result = [command, {
        "executor_type": "workspace",
        "available": True,
        "actions": actions,
        "mode": mode,
    }]
    if file_actions is not None:
        result.append({
            "executor_type": "file",
            "available": True,
            "actions": file_actions,
            "roots": ["workspace"],
        })
    return result


def pair_device(store, client, *, owner=OWNER):
    device_id = str(uuid4())
    worker_credential = uuid4().hex
    worker_headers = {"Authorization": "Bearer " + worker_credential}
    response = client.post("/v1/pair", json={
        "device_id": device_id,
        "display_name": "Synthetic worker",
        "os": "windows",
        "architecture": "x64",
        "worker_version": "0.1",
        "code": store.pairing_code(device_id),
        "credential": worker_credential,
        "capabilities": capabilities(owner),
    })
    assert response.status_code == 200, response.text
    return device_id, worker_headers


@pytest.fixture
def paired(tmp_path):
    store = Store(tmp_path / "controller.sqlite3")
    store.initialize(ADMIN["Authorization"].split()[1], AGENT["Authorization"].split()[1])
    with TestClient(create_app(store)) as client:
        device_id, worker_headers = pair_device(store, client)
        yield store, client, device_id, worker_headers


def scope(device_id, owner=OWNER):
    return {"target_device_id": device_id, "expected_execution_owner_id": owner}


def request_body(device_id):
    return {
        **scope(device_id),
        "idempotency_key": OPERATION_KEY,
        "executor_type": "workspace",
        "action": "write",
        "parameters": {"path": "result.txt", "content_b64": "YQ=="},
    }


def heartbeat(client, worker_headers, **changes):
    return client.post("/v1/worker/heartbeat", headers=worker_headers,
                       json={"capabilities": capabilities(**changes)})


def submit(client, body):
    return client.post("/v1/tasks", headers=AGENT, json=body)


def lookup(client, device_id, *, owner=OWNER, headers=AGENT):
    response = client.get("/v1/task-lookup", headers=headers,
                          params={**scope(device_id, owner), "idempotency_key": OPERATION_KEY})
    assert response.status_code == 200, response.text
    return response.json()["task"]


def assert_error(response, status, code):
    assert response.status_code == status, response.text
    assert response.json() == {"error": {"code": code}}


def assert_readiness(client, device_id, status, reason):
    response = client.get("/v1/devices", headers=AGENT)
    assert response.status_code == 200, response.text
    device = next(device for device in response.json() if device["device_id"] == device_id)
    assert (device["status"], device["sdk_ready"], device["readiness_reason"]) == (
        status, reason == "ready", reason,
    )


class _ControllerTransport:
    def __init__(self, client, headers=AGENT):
        self.client, self.headers = client, headers
        self.requests = []
        self.closed = False

    def request(self, method, path, body=None):
        self.requests.append((method, urlsplit(path).path))
        response = self.client.request(method, path, headers=self.headers, json=body)
        if response.is_error:
            raise APIError(response.json()["error"]["code"], response.status_code)
        return response.json()

    def close(self):
        self.closed = True


def test_pairing_and_previous_session_do_not_confirm_live_execution(paired):
    store, client, device_id, worker_headers = paired
    body = request_body(device_id)
    assert_readiness(client, device_id, "online", "waiting_for_heartbeat")
    assert_error(submit(client, body), 409, "device_execution_unconfirmed")

    assert heartbeat(client, worker_headers).status_code == 200
    assert_readiness(client, device_id, "online", "ready")

    store.begin_controller_session()
    assert_readiness(client, device_id, "online", "waiting_for_heartbeat")
    assert_error(submit(client, body), 409, "device_execution_unconfirmed")
    assert lookup(client, device_id) is None


def test_readiness_reports_unconfirmed_binding_for_legacy_worker(paired):
    store, client, _, _ = paired
    device_id, worker_headers = pair_device(store, client, owner=None)
    assert_readiness(client, device_id, "online", "binding_unconfirmed")
    assert heartbeat(client, worker_headers, owner=None).status_code == 200
    assert_readiness(client, device_id, "online", "binding_unconfirmed")


@pytest.mark.parametrize("other_owner", [OTHER_OWNER, None])
def test_heartbeat_can_only_confirm_original_paired_owner(paired, other_owner):
    _, client, device_id, worker_headers = paired
    assert_error(heartbeat(client, worker_headers, owner=other_owner), 403, "worker_binding_changed")
    assert_error(submit(client, request_body(device_id)), 409, "device_execution_unconfirmed")

    assert heartbeat(client, worker_headers).status_code == 200
    created = submit(client, request_body(device_id))
    assert created.status_code == 200, created.text
    assert created.json()["expected_execution_owner_id"] == OWNER


def test_bound_submit_rejects_invalid_key_owner_and_changed_replay(paired):
    _, client, device_id, worker_headers = paired
    assert heartbeat(client, worker_headers).status_code == 200
    body = request_body(device_id)
    for invalid_key in (None, "manual-operation"):
        assert_error(submit(client, {**body, "idempotency_key": invalid_key}),
                     422, "invalid_request_schema")
    assert_error(submit(client, {**body, **scope(device_id, OTHER_OWNER)}), 409, "device_binding_changed")
    assert lookup(client, device_id) is None

    first = submit(client, body)
    assert first.status_code == 200, first.text
    assert_error(submit(client, {**body, "timeout_seconds": 31}), 409, "idempotency_key_conflict")
    assert_error(submit(client, {**body, **scope(device_id, OTHER_OWNER)}), 409, "idempotency_key_conflict")
    assert lookup(client, device_id)["task_id"] == first.json()["task_id"]


@pytest.mark.parametrize("claim_before_downgrade", [False, True])
def test_write_denied_and_terminal_when_permissions_downgrade(paired, claim_before_downgrade):
    _, client, device_id, worker_headers = paired
    assert heartbeat(client, worker_headers).status_code == 200
    created = submit(client, request_body(device_id))
    assert created.status_code == 200, created.text
    task_id = created.json()["task_id"]
    if claim_before_downgrade:
        claimed = client.post("/v1/worker/claim", headers=worker_headers)
        assert claimed.status_code == 200, claimed.text
        assert claimed.json()["task"]["task_id"] == task_id
        assert claimed.json()["task"]["state"] == "dispatched"

    assert heartbeat(client, worker_headers, mode="read_only").status_code == 200
    if claim_before_downgrade:
        assert_error(client.post(f"/v1/worker/tasks/{task_id}/start", headers=worker_headers),
                     409, "capability_or_policy_denied")
    else:
        claim = client.post("/v1/worker/claim", headers=worker_headers)
        assert claim.status_code == 200, claim.text
        assert claim.json()["task"] is None

    failed = lookup(client, device_id)
    assert failed["task_id"] == task_id
    assert failed["state"] == "failed"
    assert failed["error"]["code"] == "capability_or_policy_denied"
    assert failed["result"] is None
    assert_error(client.post(f"/v1/worker/tasks/{task_id}/start", headers=worker_headers),
                 409, "task_cannot_start")


def test_running_start_retry_rechecks_binding_without_rewriting_receipt(paired):
    _, client, device_id, worker_headers = paired
    assert heartbeat(client, worker_headers).status_code == 200
    created = submit(client, request_body(device_id))
    assert created.status_code == 200, created.text
    task_id = created.json()["task_id"]
    start_path = f"/v1/worker/tasks/{task_id}/start"
    claim = client.post("/v1/worker/claim", headers=worker_headers)
    assert claim.json()["task"]["task_id"] == task_id
    assert client.post(start_path, headers=worker_headers).status_code == 200
    assert heartbeat(client, worker_headers, mode="read_only").status_code == 200
    assert_error(client.post(start_path, headers=worker_headers), 409, "capability_or_policy_denied")
    assert lookup(client, device_id)["state"] == "running"


def test_original_receipt_is_scoped_and_survives_revocation(paired):
    _, client, device_id, worker_headers = paired
    assert heartbeat(client, worker_headers).status_code == 200
    body = {**request_body(device_id), "executor_type": "command", "action": "run",
            "parameters": {"profile": "proof"}}
    created = submit(client, body)
    assert created.status_code == 200, created.text
    task_id = created.json()["task_id"]
    resource = f"/v1/tasks/{task_id}"
    worker_resource = f"/v1/worker/tasks/{task_id}"
    other_device = str(uuid4())

    for headers, params in ((ADMIN, scope(device_id)), (AGENT, scope(other_device)),
                            (AGENT, scope(device_id, OTHER_OWNER))):
        assert_error(client.post(resource + "/cancel", headers=headers, params=params), 404, "task_not_found")
    assert lookup(client, device_id)["state"] == "authorized"

    claimed = client.post("/v1/worker/claim", headers=worker_headers)
    assert claimed.status_code == 200, claimed.text
    assert claimed.json()["task"]["task_id"] == task_id
    started = client.post(worker_resource + "/start", headers=worker_headers)
    assert started.status_code == 200, started.text
    result = {"exit_code": 0, "stdout": "synthetic receipt"}
    reported = client.post(worker_resource + "/report", headers=worker_headers,
                           json={"state": "succeeded", "result": result})
    assert reported.status_code == 200, reported.text
    assert client.post(f"/v1/devices/{device_id}/revoke", headers=ADMIN).status_code == 200

    receipt = lookup(client, device_id)
    assert (receipt["task_id"], receipt["state"], receipt["result"]) == (task_id, "succeeded", result)
    scoped = client.get(resource, headers=AGENT, params=scope(device_id))
    assert scoped.status_code == 200, scoped.text
    assert scoped.json() == receipt
    exact_replay = submit(client, body)
    assert exact_replay.status_code == 200, exact_replay.text
    assert exact_replay.json()["task_id"] == task_id
    assert_error(submit(client, {**body, "idempotency_key": "agent-" + "1" * 64}), 404, "device_not_found")

    assert lookup(client, other_device) is None
    assert lookup(client, device_id, owner=OTHER_OWNER) is None
    assert lookup(client, device_id, headers=ADMIN) is None
    for headers, params in ((ADMIN, scope(device_id)), (AGENT, scope(other_device)),
                            (AGENT, scope(device_id, OTHER_OWNER))):
        assert_error(client.get(resource, headers=headers, params=params), 404, "task_not_found")


@pytest.mark.parametrize("status", ["offline", "revoked"])
def test_fresh_sdk_lookup_recovers_scoped_receipt_without_live_worker(paired, monkeypatch, tmp_path, status):
    store, client, device_id, worker_headers = paired
    assert heartbeat(client, worker_headers).status_code == 200
    operation = "read-receipt-after-restart"
    with LanSession(_ControllerTransport(client), device_id) as session:
        created = session.submit(operation, "command", "run", {"profile": "proof"})
        owner_id = session.execution_owner_id
    task_id = created["task_id"]
    worker_resource = f"/v1/worker/tasks/{task_id}"
    claim = client.post("/v1/worker/claim", headers=worker_headers)
    assert claim.status_code == 200, claim.text
    assert claim.json()["task"]["task_id"] == task_id
    assert client.post(worker_resource + "/start", headers=worker_headers).status_code == 200
    result = {"exit_code": 0, "stdout": "original receipt"}
    reported = client.post(worker_resource + "/report", headers=worker_headers,
                           json={"state": "succeeded", "result": result})
    assert reported.status_code == 200, reported.text

    if status == "offline":
        with store.transaction() as db:
            db.execute("UPDATE devices SET last_seen=0 WHERE id=?", (device_id,))
    else:
        assert client.post(f"/v1/devices/{device_id}/revoke", headers=ADMIN).status_code == 200
    store.begin_controller_session()
    assert_readiness(client, device_id, status, status)
    with pytest.raises(LanSdkError, match="^device_unavailable$"):
        LanSession(_ControllerTransport(client), device_id, expected_execution_owner_id=owner_id)

    transport = _ControllerTransport(client)
    config = tmp_path / "client.json"

    def reopen(path):
        assert path == config
        return transport

    monkeypatch.setattr(ControllerClient, "from_file", staticmethod(reopen))
    with LanReceiptLookup.open(config, device_id, owner_id) as restored:
        assert not hasattr(restored, "submit")
        assert not hasattr(restored, "cancel")
        receipt = restored.query_original(operation)
        assert (receipt["task_id"], receipt["state"], receipt["result"]) == (task_id, "succeeded", result)
        assert restored.get_task(task_id) == receipt
    assert transport.closed
    assert transport.requests == [("GET", "/v1/task-lookup"), ("GET", f"/v1/tasks/{task_id}")]

    for device, owner, headers in ((str(uuid4()), owner_id, AGENT), (device_id, OTHER_OWNER, AGENT),
                                   (device_id, owner_id, ADMIN)):
        with LanReceiptLookup(_ControllerTransport(client, headers), device, owner) as wrong_scope:
            assert wrong_scope.query_original(operation) is None
            with pytest.raises(LanSdkError, match="^task_not_found$") as error:
                wrong_scope.get_task(task_id)
            assert error.value.status == 404


def test_file_hash_respects_legacy_capabilities_and_preserves_original_receipt(paired, tmp_path):
    _, client, device_id, worker_headers = paired
    body = {**request_body(device_id), "executor_type": "file", "action": "sha256",
            "parameters": {"root": "workspace", "path": "sample.bin"}}
    unbound = {key: value for key, value in body.items() if key != "expected_execution_owner_id"}
    outside_root = {**body, "parameters": {"root": "unlisted", "path": "sample.bin"}}
    assert_error(submit(client, body), 409, "device_execution_unconfirmed")
    assert_error(submit(client, unbound), 403, "capability_or_policy_denied")
    legacy = heartbeat(client, worker_headers, mode="read_only", file_actions=["read"])
    assert legacy.status_code == 200 and legacy.json()["file_sha256"] is True
    assert_error(submit(client, body), 403, FILE_SHA256_WORKER_UNSUPPORTED)
    assert_error(submit(client, unbound), 403, FILE_SHA256_WORKER_UNSUPPORTED)
    assert_error(submit(client, outside_root), 403, "capability_or_policy_denied")
    assert_error(submit(client, {**unbound, "parameters": outside_root["parameters"]}),
                 403, "capability_or_policy_denied")
    assert_error(submit(client, {**body, "expected_execution_owner_id": OTHER_OWNER}),
                 409, "device_binding_changed")
    assert lookup(client, device_id) is None
    with LanSession(_ControllerTransport(client), device_id, expected_execution_owner_id=OWNER) as session:
        with pytest.raises(LanSdkError) as rejected:
            session.submit("hash-proof", "file", "sha256", body["parameters"])
        assert (rejected.value.code, rejected.value.status) == (FILE_SHA256_WORKER_UNSUPPORTED, 403)
        assert FILE_SHA256_WORKER_HINT in str(rejected.value)

    assert heartbeat(client, worker_headers, mode="read_only", file_actions=["read", "sha256"]).status_code == 200
    assert_error(submit(client, outside_root), 403, "capability_or_policy_denied")

    created = submit(client, body)
    assert created.status_code == 200, created.text
    task_id = created.json()["task_id"]
    claim = client.post("/v1/worker/claim", headers=worker_headers)
    assert claim.status_code == 200, claim.text
    assert claim.json()["task"]["task_id"] == task_id
    worker_resource = f"/v1/worker/tasks/{task_id}"
    assert client.post(worker_resource + "/start", headers=worker_headers).status_code == 200

    payload = b"sample file for digest only\n" * 4096
    (tmp_path / "sample.bin").write_bytes(payload)
    policy = {"roots": {"workspace": str(tmp_path)}, "desktop_access": {"mode": "read_only"}}
    report = executors.execute_task(claim.json()["task"], policy)
    result = {"size_bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
    assert report == {"state": "succeeded", "result": result, "error": None}
    for bogus_result in (
        {**result, "content_b64": "YQ=="},
        {**result, "size_bytes": True},
        {**result, "size_bytes": MAX_FILE_SHA256_BYTES + 1},
        {**result, "sha256": "x" * 64},
    ):
        invalid = client.post(worker_resource + "/report", headers=worker_headers,
                              json={**report, "result": bogus_result})
        assert_error(invalid, 422, "invalid_file_evidence")
    assert lookup(client, device_id)["state"] == "running"
    assert client.post(worker_resource + "/report", headers=worker_headers, json=report).status_code == 200

    assert client.post(f"/v1/devices/{device_id}/revoke", headers=ADMIN).status_code == 200
    receipt = lookup(client, device_id)
    assert (receipt["task_id"], receipt["state"], receipt["result"]) == (task_id, "succeeded", result)
    assert_error(submit(client, {**body, "idempotency_key": "agent-" + "1" * 64}), 404, "device_not_found")


def test_file_hash_stays_root_scoped_and_keeps_the_normal_read_limit(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (tmp_path / "outside.bin").write_bytes(b"outside configured root")
    (workspace / "large.bin").write_bytes(b"b" * 65537)
    (workspace / "empty.bin").touch()
    policy = {"roots": {"workspace": str(workspace)}}

    def execute(action, path, cancel=None):
        return executors.execute_task({"executor_type": "file", "action": action,
                                       "parameters": {"root": "workspace", "path": path}}, policy, cancel)

    assert execute("sha256", "../outside.bin")["error"]["code"] == "POLICY_DENIED"
    assert execute("read", "large.bin")["error"]["code"] == "FILE_TOO_LARGE"
    assert execute("sha256", "empty.bin")["result"] == {
        "size_bytes": 0, "sha256": hashlib.sha256(b"").hexdigest(),
    }

    monkeypatch.setattr(executors, "MAX_FILE_SHA256_BYTES", 65536)
    assert execute("sha256", "large.bin")["error"]["code"] == "FILE_TOO_LARGE"


@pytest.mark.parametrize(("interrupt", "state", "code"), [
    ("cancel", "cancelled", "CANCELLED"),
    ("modify", "failed", "FILE_CHANGED"),
])
def test_file_hash_discards_partial_digest(tmp_path, monkeypatch, interrupt, state, code):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"sample for bounded reads" * 4096)
    policy = {"roots": {"workspace": str(tmp_path)}}
    task = {"executor_type": "file", "action": "sha256",
            "parameters": {"root": "workspace", "path": "sample.bin"}}
    cancelled = Event()
    native_read, native_fstat = os.read, os.fstat
    read_fd = None

    def read_and_interrupt(fd, length):
        nonlocal read_fd
        chunk = native_read(fd, length)
        if chunk:
            read_fd = fd
            if interrupt == "cancel":
                cancelled.set()
        return chunk

    def stat_after_read(fd):
        info = native_fstat(fd)
        if interrupt == "modify" and fd == read_fd:
            return SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino, st_size=info.st_size,
                                   st_mtime_ns=info.st_mtime_ns + 1, st_ctime_ns=info.st_ctime_ns,
                                   st_nlink=info.st_nlink)
        return info

    monkeypatch.setattr(os, "read", read_and_interrupt)
    monkeypatch.setattr(os, "fstat", stat_after_read)
    result = executors.execute_task(task, policy, cancelled)
    assert (result["state"], result["result"], result["error"]["code"]) == (state, None, code)


def _mcp_get_task(server, task_id, **options):
    result = asyncio.run(server.call_tool("get_task", {"task_id": task_id, **options}))
    assert not result.is_error
    return json.loads(result.content[0].text)


def _read_result(data):
    return {"content_b64": base64.b64encode(data).decode("ascii"),
            "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def test_mcp_can_preview_retained_file_read_without_submitting_again(paired, tmp_path):
    pytest.importorskip("mcp")
    from mcp.server.mcpserver.exceptions import UnexpectedToolError

    _, client, device_id, worker_headers = paired
    assert heartbeat(client, worker_headers, file_actions=["read"]).status_code == 200
    body = {**request_body(device_id), "executor_type": "file", "action": "read",
            "parameters": {"root": "workspace", "path": "manifest.txt"}}
    submitted = submit(client, body)
    assert submitted.status_code == 200, submitted.text
    task_id = submitted.json()["task_id"]
    task = client.post("/v1/worker/claim", headers=worker_headers).json()["task"]
    assert task["task_id"] == task_id
    worker_resource = f"/v1/worker/tasks/{task_id}"
    assert client.post(worker_resource + "/start", headers=worker_headers).status_code == 200
    sample = "digest\tlecture café\r\n".encode("utf-8-sig")
    (tmp_path / "manifest.txt").write_bytes(sample)
    report = executors.execute_task(task, {"roots": {"workspace": str(tmp_path)}})
    assert client.post(worker_resource + "/report", headers=worker_headers, json=report).status_code == 200
    assert client.post(f"/v1/devices/{device_id}/revoke", headers=ADMIN).status_code == 200
    original = public_task_receipt(lookup(client, device_id))
    assert original["result"] == report["result"]

    transport = _ControllerTransport(client)
    server = create_mcp(transport)
    tool = next(tool for tool in asyncio.run(server.list_tools()) if tool.name == "get_task")
    assert tool.input_schema["properties"]["include_text"]["default"] is False
    assert _mcp_get_task(server, task_id) == original
    assert _mcp_get_task(server, task_id, include_text=False) == original
    assert _mcp_get_task(server, task_id, include_text=True) == {
        **original, "text_preview": {"encoding": "utf-8", "text": "digest\tlecture café\r\n"},
    }
    resource = f"/v1/tasks/{task_id}"
    assert transport.requests == [("GET", resource)] * 3
    assert public_task_receipt(lookup(client, device_id)) == original

    denied = _ControllerTransport(client, headers={})
    with pytest.raises(UnexpectedToolError) as failure:
        _mcp_get_task(create_mcp(denied), task_id, include_text=True)
    assert (failure.value.__cause__.status, failure.value.__cause__.code) == (401, "unauthenticated")
    assert denied.requests == [("GET", resource)]


@pytest.mark.parametrize(("raw", "result_changes", "receipt_changes", "preview"), [
    (b"", {}, {}, ""),
    (b"a" * 8192, {}, {}, "a" * 8192),
    (b"a" * 8193, {}, {}, None),
    (b"ordinary text", {"sha256": "0" * 64}, {}, None),
    (b"ordinary text", {"size_bytes": 0}, {}, None),
    (b"x", {"size_bytes": True}, {}, None),
    (b"ordinary text", {"content_b64": "e!=="}, {}, None),
    (b"ordinary text", {"content_b64": "YQ==" * 9000}, {}, None),
    (b"ordinary text", {"content_b64": None}, {}, None),
    (b"\xff\xfe", {}, {}, None),
    (b"x\x00", {}, {}, None),
    (b"\xc2\x85", {}, {}, None),
    (b"ordinary text", {}, {"state": "authorized"}, None),
    (b"ordinary text", {}, {"state": "failed"}, None),
    (b"ordinary text", {}, {"executor_type": "workspace"}, None),
    (b"ordinary text", {}, {"action": "sha256"}, None),
], ids=["empty", "limit", "over-limit", "wrong-hash", "wrong-length", "bool-size", "bad-base64",
        "oversize-base64", "missing-content", "non-utf8", "nul", "unicode-control",
        "pending", "failed", "other-executor", "checksum-action"])
def test_mcp_preview_only_projects_verified_bounded_utf8(raw, result_changes, receipt_changes, preview):
    pytest.importorskip("mcp")
    task_id = str(uuid4())
    raw_result = {**_read_result(raw), **result_changes}
    original = {"task_id": task_id, "state": "succeeded", "executor_type": "file", "action": "read",
                "result": raw_result, **receipt_changes}

    def request(method, path, body=None):
        assert (method, path, body) == ("GET", f"/v1/tasks/{task_id}", None)
        return original

    expected = public_task_receipt(original)
    if preview is not None:
        expected["text_preview"] = {"encoding": "utf-8", "text": preview}
    server = create_mcp(SimpleNamespace(request=request))
    assert _mcp_get_task(server, task_id, include_text=True) == expected
    assert "text_preview" not in original
    assert _mcp_get_task(server, task_id)["result"] == raw_result


def test_mcp_preview_excludes_checksum_results_and_late_recovery_evidence():
    pytest.importorskip("mcp")
    task_id = str(uuid4())
    original_data = _read_result(b"terminal recovery")
    for task in (
        {"action": "sha256", "state": "succeeded", "result": {
            name: original_data[name] for name in ("size_bytes", "sha256")
        }},
        {"action": "read", "state": "unknown", "result": None, "recovery_evidence": {
            "state": "succeeded", "result": original_data,
        }},
    ):
        original = {"task_id": task_id, "executor_type": "file", **task}
        server = create_mcp(SimpleNamespace(request=lambda *_: original))
        assert _mcp_get_task(server, task_id, include_text=True) == public_task_receipt(original)
