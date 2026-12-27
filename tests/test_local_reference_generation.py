"""The direct local editor generation is a freshness fence, never a credential."""
from types import SimpleNamespace

import pytest

from runtime_protocol.errors import ForbiddenError, AuthorizationError
from runtime_protocol.local_reference_host import mount_local_reference_editor
from runtime_protocol.local_reference_inspector import LocalReferenceBinding


ORIGIN = "http://localhost:3000"
PORT = SimpleNamespace(project_id="p", timeline_id="t")


def test_neutral_or_unprovisioned_runtime_cannot_attach_inspector():
    for profile in ("neutral", "astrid"):
        daemon = SimpleNamespace(authoring_profile=profile, httpd=None, service=None)
        with pytest.raises(AuthorizationError), mount_local_reference_editor(
            daemon, client=None, origin=ORIGIN, project_id="p", timeline_id="t"
        ):
            pytest.fail("unavailable authority")


@pytest.mark.parametrize("value", ["", "b" * 31, "x" * 32, "/preview"])
def test_malformed_generation_is_refused(value):
    with pytest.raises(ValueError):
        LocalReferenceBinding(ORIGIN, PORT, mount_id=value)


@pytest.mark.parametrize("headers", [[], ["a" * 32], ["b" * 32, "b" * 32]])
def test_previous_absent_or_duplicate_generation_cannot_edit(headers):
    binding = LocalReferenceBinding(ORIGIN, PORT, mount_id="b" * 32)
    values = {"Host": ["127.0.0.1:17391"], "Origin": [ORIGIN],
              "Authorization": [object()], "X-Astrid-Reference-Mount": headers}
    handler = SimpleNamespace(server=SimpleNamespace(server_port=17391, server_address=("127.0.0.1", 17391)),
                              client_address=("127.0.0.1", 3000), _header_values=lambda key: values.get(key, []))
    with pytest.raises(ForbiddenError, match="no longer active"):
        binding.serve(handler)
