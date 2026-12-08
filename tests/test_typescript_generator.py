from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import shutil
import sys


def test_typescript_conformance_generator_is_byte_stable(tmp_path: Path) -> None:
    root = Path(__file__).parents[1]
    script = root / "tools" / "generate_typescript_conformance.mjs"
    contract = root / "contract" / "openapi" / "workspace-v1.yaml"
    schema = root / "contract" / "manifest.json"
    component = root / "contract" / "component-manifest.json"
    first, second = tmp_path / "first", tmp_path / "second"
    command = ["node", str(script), "--contract", str(contract), "--schema-manifest", str(schema), "--component-manifest", str(component)]
    subprocess.run([*command, "--output-root", str(first)], check=True)
    subprocess.run([*command, "--output-root", str(second)], check=True)
    def inventory(path: Path) -> dict[str, str]:
        return {item.relative_to(path).as_posix(): hashlib.sha256(item.read_bytes()).hexdigest() for item in path.rglob("*") if item.is_file()}
    assert inventory(first) == inventory(second)
    manifest = json.loads((first / "manifest.json").read_text())
    assert manifest["generator"] == "GENERATOR-TYPESCRIPT-CONFORMANCE"
    assert manifest["component_manifest_id"] == "GENERATOR-CONFORMANCE-ID"
    client_source = (first / "conformance" / "typescript" / "generated.ts").read_text()
    assert "class WorkspaceClient" in client_source
    assert "async call(" in client_source
    assert "Authorization" in client_source
    from generators.generate import contract_digest
    assert f'export const SCHEMA_DIGEST = "{contract_digest()}" as const;' in client_source
    assert (first / "fixture-handshake.json").read_bytes() == (root / "conformance" / "fixtures" / "handshake.json").read_bytes()
    check = [*command, "--check", "--source-root", str(root), "--fixture-root", str(root / "conformance" / "fixtures")]
    assert subprocess.run(check, capture_output=True, text=True).returncode == 0
    assert manifest["operations"]
    assert manifest["schema_digest"] == contract_digest()


def test_typescript_generator_check_rejects_client_and_manifest_mutation(tmp_path: Path) -> None:
    root = Path(__file__).parents[1]
    script = root / "tools" / "generate_typescript_conformance.mjs"
    contract = root / "contract" / "openapi" / "workspace-v1.yaml"
    schema = root / "contract" / "manifest.json"
    component = root / "contract" / "component-manifest.json"
    source = tmp_path / "source"
    (source / "conformance" / "typescript").mkdir(parents=True)
    shutil.copyfile(root / "conformance" / "typescript" / "generated.ts", source / "conformance" / "typescript" / "generated.ts")
    shutil.copyfile(root / "conformance" / "typescript" / "contract-metadata.ts", source / "conformance" / "typescript" / "contract-metadata.ts")
    check = ["node", str(script), "--contract", str(contract), "--schema-manifest", str(schema), "--component-manifest", str(component), "--check", "--source-root", str(source)]
    assert subprocess.run(check, capture_output=True, text=True).returncode == 0
    client = source / "conformance" / "typescript" / "generated.ts"
    client.write_text(client.read_text() + "// mutation\n")
    assert subprocess.run(check, capture_output=True, text=True).returncode != 0
    shutil.copyfile(root / "conformance" / "typescript" / "generated.ts", client)
    changed = json.loads(component.read_text())
    changed["fixtures"][0]["value"]["sequence"] = 2
    mutated_component = tmp_path / "component-manifest.json"
    mutated_component.write_text(json.dumps(changed, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
    changed_check = ["node", str(script), "--contract", str(contract), "--schema-manifest", str(schema), "--component-manifest", str(mutated_component), "--check", "--source-root", str(source)]
    assert subprocess.run(changed_check, capture_output=True, text=True).returncode != 0


def test_typescript_generator_check_rejects_source_symlink_escapes(tmp_path: Path) -> None:
    root = Path(__file__).parents[1]
    script = root / "tools" / "generate_typescript_conformance.mjs"
    contract = root / "contract" / "openapi" / "workspace-v1.yaml"
    schema = root / "contract" / "manifest.json"
    original = json.loads((root / "contract" / "component-manifest.json").read_text())

    for field, output_name in (("source", "generated.ts"), ("metadata_source", "contract-metadata.ts")):
        for kind in ("intermediate", "leaf"):
            changed = json.loads(json.dumps(original))
            source = tmp_path / f"{field}-{kind}-source"
            outside = tmp_path / f"{field}-{kind}-outside"
            source.mkdir()
            outside.mkdir()
            for client in changed["clients"]:
                if client["generator"] == "GENERATOR-TYPESCRIPT-CONFORMANCE":
                    client[field] = f"linked/{output_name}"
            component = tmp_path / f"component-{field}-{kind}.json"
            component.write_text(json.dumps(changed, ensure_ascii=False, sort_keys=True, indent=2) + "\n")

            expected = tmp_path / f"expected-{field}-{kind}"
            generate = [
                "node", str(script), "--contract", str(contract), "--schema-manifest", str(schema),
                "--component-manifest", str(component), "--output-root", str(expected),
            ]
            subprocess.run(generate, check=True, capture_output=True, text=True)

            normal = source / "conformance" / "typescript"
            normal.mkdir(parents=True)
            other_name = "contract-metadata.ts" if output_name == "generated.ts" else "generated.ts"
            shutil.copyfile(expected / "conformance" / "typescript" / other_name, normal / other_name)
            if kind == "intermediate":
                shutil.copyfile(expected / "conformance" / "typescript" / output_name, outside / output_name)
                (source / "linked").symlink_to(outside, target_is_directory=True)
            else:
                shutil.copyfile(expected / "conformance" / "typescript" / output_name, outside / output_name)
                (source / "linked").symlink_to(outside / output_name)

            check = [
                "node", str(script), "--contract", str(contract), "--schema-manifest", str(schema),
                "--component-manifest", str(component), "--check", "--source-root", str(source),
            ]
            result = subprocess.run(check, capture_output=True, text=True)
            assert result.returncode != 0
            assert "symlink" in result.stderr

def test_extension_app_state_contract_and_generated_clients(tmp_path: Path) -> None:
    root = Path(__file__).parents[1]
    subprocess.run([sys.executable, str(root / "generators/generate.py"), "--check"], cwd=root, check=True)
    subprocess.run([sys.executable, str(root / "scripts/artifact_manifest.py"), "--check"], cwd=root, check=True)
    import yaml
    from jsonschema import Draft202012Validator

    document = yaml.safe_load((root / "contract/openapi/workspace-v1.yaml").read_text())
    schema = document["components"]["schemas"]["UpdateAppState"]
    authority = {"actor_id": "alice", "realm_id": "realm", "runtime_instance_id": "instance",
                 "runtime_session_id": "boot"}
    body = {"content": {"value": 1}, "expected_version": 0, "expected_authority": authority}
    validator = Draft202012Validator(schema)
    validator.validate(body)
    validator.validate({"content": {}, "expected_version": 0})
    assert not validator.is_valid({**body, "expected_authority": {**authority, "actor_id": ""}})
    assert not validator.is_valid({**body, "expected_authority": {**authority, "extra": "no"}})
    for field in authority:
        assert not validator.is_valid({**body, "expected_authority": {k: v for k, v in authority.items() if k != field}})

    # Compile only the two actual client projections and exercise their wire
    # behavior, including the refusal before transport for an absent condition.
    product = root / "packages/typescript/src/generated.ts"
    conformance = root / "conformance/typescript/generated.ts"
    compiler = shutil.which("tsc")
    assert compiler, "focused proof requires the locked TypeScript compiler"
    output = tmp_path / "client-js"
    subprocess.run([compiler, "--target", "ES2022", "--module", "commonjs", "--strict",
                    "--skipLibCheck", "--outDir", str(output), "--rootDir", str(root),
                    str(product), str(conformance)], cwd=root, check=True, capture_output=True, text=True)
    script = r"""
const assert = require("node:assert/strict");
const authority = { actor_id: "alice", realm_id: "realm", runtime_instance_id: "instance", runtime_session_id: "boot" };
const content = { value: 1 };
async function check(path) {
  const { WorkspaceClient } = require(path);
  const calls = [];
  const transport = async (method, path, headers, body) => {
    const data = JSON.parse(new TextDecoder().decode(body));
    calls.push({ method, path, headers, data });
    const key = path.split("/").at(-1);
    return { status: 200, headers: {}, body: new TextEncoder().encode(JSON.stringify({
      data: { scope: "user", actor_id: "alice", key, content: data.content, version: 1, created_at: "t", updated_at: "t" },
      receipt: null
    })) };
  };
  const client = new WorkspaceClient("http://runtime", "token", transport);
  await assert.rejects(client.updateUserAppState("ext.demo", content, 0, "missing"), /expected_authority/);
  assert.equal(calls.length, 0);
  const saved = await client.updateUserAppState("ext.demo", content, 0, "one", authority);
  assert.equal(saved.actor_id, "alice");
  assert.equal(calls[0].method, "PUT");
  assert.equal(calls[0].path, "/v1/app-state/user/ext.demo");
  assert.equal(calls[0].headers["Idempotency-Key"], "one");
  assert.deepEqual(calls[0].data, { content, expected_version: 0, expected_authority: authority });
  await client.updateUserAppState("editor-tour", content, 0, "two");
  assert.deepEqual(calls[1].data, { content, expected_version: 0 });
  await client.updateUserAppState("editor-tour", content, 0, "extra", authority);
  assert.deepEqual(calls[2].data, { content, expected_version: 0, expected_authority: authority });
  assert.equal(calls.length, 3);
}
(async () => { for (const path of process.argv.slice(1)) await check(path); })().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
"""
    subprocess.run(["node", "-e", script, str(output / "packages/typescript/src/generated.js"),
                    str(output / "conformance/typescript/generated.js")], check=True)


def test_typescript_list_generations_forwards_expected_authority():
    """S35-2dB: listGenerations keeps its filters and carries the receiving authority."""
    source = (Path(__file__).parents[1] / "packages/typescript/src/generated.ts").read_text(encoding="utf-8")
    line = next(item for item in source.splitlines() if item.startswith("  async listGenerations("))
    assert 'filters: { kind?: string; model?: string; target?: string; tag?: string } = {}, expectedAuthority?: AppStateAuthority' in line
    assert 'query.set("expected_authority", JSON.stringify(expectedAuthority))' in line
