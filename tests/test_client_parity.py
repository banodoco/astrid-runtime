from __future__ import annotations

import ast
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "packages" / "python"))
from astrid_runtime_client.generated import OPERATIONS as PYTHON_OPERATIONS  # noqa: E402
from astrid_runtime_client.generated import PROTOCOL as PYTHON_PROTOCOL  # noqa: E402
from astrid_runtime_client.generated import SCHEMA_DIGEST as PYTHON_SCHEMA_DIGEST  # noqa: E402


def _operation_ids() -> list[str]:
    return [
        line.split(":", 1)[1].strip()
        for line in (ROOT / "contract" / "openapi" / "workspace-v1.yaml").read_text().splitlines()
        if re.match(r"^\s+operationId:", line)
    ]


def _typescript_operations() -> list[str]:
    source = (ROOT / "packages" / "typescript" / "src" / "contract-metadata.ts").read_text()
    match = re.search(r"^export const OPERATIONS = (\[.*\]) as const;$", source, re.MULTILINE)
    assert match, "TypeScript contract metadata must export generated operations"
    return json.loads(match.group(1))


def _python_methods() -> set[str]:
    source = (ROOT / "packages" / "python" / "astrid_runtime_client" / "generated.py").read_text()
    module = ast.parse(source)
    client = next(node for node in module.body if isinstance(node, ast.ClassDef) and node.name == "WorkspaceClient")
    return {
        node.name
        for node in client.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and not node.name.startswith("_")
    }


def _snake_case(operation: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", operation).lower()


def test_product_clients_match_canonical_contract_projection() -> None:
    manifest = json.loads((ROOT / "contract" / "manifest.json").read_text())
    component = json.loads((ROOT / "contract" / "component-manifest.json").read_text())
    typescript_source = (ROOT / "packages" / "typescript" / "src" / "generated.ts").read_text()
    typescript_methods = set(re.findall(r"^  async (\w+)\(", typescript_source, re.MULTILINE))
    operation_ids = _operation_ids()

    # listDocuments gained `expectedAuthority` in 0c74dc1 (S35-2c-R2 forwards
    # expected_authority in the generated clients); assert the current signature.
    assert "async listDocuments(projectId: string, cursor?: string, limit = 50, kind?: string, expectedAuthority?: AppStateAuthority)" in typescript_source
    assert "kind !== undefined ? `&kind=${encodeURIComponent(kind)}`" in typescript_source
    openapi_source = (ROOT / "contract" / "openapi" / "workspace-v1.yaml").read_text()
    assert "{ name: kind, in: query, schema: { type: string } }" in openapi_source

    assert manifest["protocol"] == component["protocol"] == "workspace.v1"
    assert manifest["generated"]["python"] == "packages/python/astrid_runtime_client/generated.py"
    assert manifest["generated"]["typescript"] == "packages/typescript/src/generated.ts"
    assert list(PYTHON_OPERATIONS) == operation_ids
    assert _typescript_operations() == operation_ids
    # Product-facing clients retain three typed helpers over existing wire routes:
    # the timeline save helper delegates to canonical document/timeline operations,
    # the streaming object helper delegates to canonical project-object ingest, and
    # `cancel_waits` closes the client's own wait subscriptions in-process (it
    # changes no task or lease). None of them adds a wire operation; the canonical
    # projection is still asserted by `list(PYTHON_OPERATIONS) == operation_ids`.
    assert _python_methods() - {_snake_case(operation) for operation in operation_ids} == {
        "update_timeline_document",
        "ingest_project_object_stream",
        "cancel_waits",
    }
    assert typescript_methods - set(operation_ids) == {"updateTimelineDocument"}
    assert typescript_methods == set(operation_ids) | {"updateTimelineDocument"}
    assert "getTimeline" not in typescript_methods
    assert "getProjectTimeline" in typescript_methods
    assert {"publishParentComposition", "getProjectShotRevision", "getProjectTimelineRevision"}.issubset(typescript_methods)
    assert {"publish_parent_composition", "get_project_shot_revision", "get_project_timeline_revision"}.issubset(_python_methods())
    assert "actual_target?: ExecutionTarget" in typescript_source
    assert "executor_incarnation?: string" in typescript_source
    assert "provider_state_unknown" in typescript_source
    assert "export interface ChildAuthorityRequest" in typescript_source
    assert "child?: ChildAuthorityChild" in typescript_source
    assert "derived_inputs?: DerivedInputDescriptor[]" in typescript_source
    assert "body: ChildAuthorityRequest" in typescript_source

    component_digest = "sha256:" + hashlib.sha256((ROOT / "contract" / "component-manifest.json").read_bytes()).hexdigest()
    from generators.generate import contract_digest

    contract_digest_value = contract_digest()
    typescript_metadata = (ROOT / "packages" / "typescript" / "src" / "contract-metadata.ts").read_text()
    assert PYTHON_PROTOCOL == "workspace.v1"
    assert PYTHON_SCHEMA_DIGEST == contract_digest_value
    assert f'COMPONENT_MANIFEST_SHA256 = "{component_digest}"' in typescript_metadata
    assert f'SCHEMA_DIGEST = "{contract_digest_value}"' in typescript_metadata


def test_recoverable_snapshot_client_projection_is_canonical() -> None:
    typescript = (ROOT / "packages/typescript/src/generated.ts").read_text()
    python = (ROOT / "packages/python/astrid_runtime_client/generated.py").read_text()
    assert "publishRecoverableSnapshot" in _operation_ids()
    assert "publish_recoverable_snapshot" in _python_methods()
    assert "body: RecoverableSnapshotRequest" in typescript
    assert "Promise<MutationResult<ManagedOutput>>" in typescript
    assert '/recoverable-snapshots' in typescript and '/recoverable-snapshots' in python
    assert 'output: DerivedInputDescriptor' in typescript


def test_view_write_scope_and_composition_retirement_contract():
    import yaml

    contract = yaml.safe_load((ROOT / "contract/openapi/workspace-v1.yaml").read_text())
    timeline = "/v1/projects/{project_id}/timelines/{timeline_id}"
    view = contract["paths"][timeline + "/views"]["post"]
    assert {"$ref": "#/components/parameters/IdempotencyKey"} in view["parameters"]
    assert "projects:write" in view["description"]
    assert "409" in view["responses"]
    inspect = contract["paths"][timeline + "/inspect"]["post"]
    assert {"$ref": "#/components/parameters/IdempotencyKey"} not in inspect["parameters"]
    publication = contract["paths"][timeline + "/composition-revisions"]["post"]
    assert publication["responses"] == {"410": {"$ref": "#/components/responses/RetiredRoute"}}
    for text in ("headless", "commitTimeline", "Authentication", "JSON decoding", "idempotency", "writes", "prefetched"):
        assert text in publication["description"]


def test_retired_route_declarations_match_runtime_gates():
    import yaml

    contract = yaml.safe_load((ROOT / "contract/openapi/workspace-v1.yaml").read_text())
    operations = {operation["operationId"]: operation
                  for path in contract["paths"].values() for operation in path.values()
                  if isinstance(operation, dict) and "operationId" in operation}
    retired = {"410": {"$ref": "#/components/responses/RetiredRoute"}}
    for name in ("publishParentComposition", "replaceParentCompositionMedia", "createTimelineDocument",
                 "replaceTimelineClip", "publishTimelineRender"):
        assert operations[name]["responses"] == retired
    for name in ("createDocument", "getDocument", "updateDocument", "recoverTimeline",
                 "createProjectShot", "updateProjectShot", "archiveProjectShot", "recoverProjectShot",
                 "addShotItem", "removeShotItem", "reorderShotItems"):
        assert operations[name]["responses"]["410"] == retired["410"]
        assert any(status.startswith("2") for status in operations[name]["responses"])
    assert "410" not in operations["promoteProjectShotCandidate"]["responses"]
    assert "410" not in operations["commitTimeline"]["responses"]
    assert operations["commitTimeline"]["responses"]["409"]["content"]["application/json"]["schema"] == {
        "$ref": "./schemas/common.json#/$defs/Error"}
    assert contract["components"]["responses"]["RetiredRoute"]["content"]["application/json"]["schema"] == {
        "$ref": "./schemas/common.json#/$defs/Error"}
