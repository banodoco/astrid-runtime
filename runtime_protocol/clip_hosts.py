"""The installed Astrid clip host, installed under its explicit profile.

Runtime start-up and the HTTP door share this one installation, so the
automatic preview scheduler has its host whether or not a browser has made a
request since the process started. A neutral Runtime never reaches here, so it
imports no Agent code and schedules no preview.
"""

from __future__ import annotations

from .errors import ValidationError


def install_astrid_clip_hosts(runtime):
    """Register the installed Astrid clip and preview hosts on ``runtime``.

    Hosts already installed (by this function or by a caller) are kept.
    """
    if runtime._clip_host is not None and runtime._element_preview_host is not None:
        return runtime
    from astrid.sdk.exceptions import AstridSDKError
    from astrid.sdk.invocation import invoke_host_clip_preview, invoke_host_clip_render

    def preview_host(**kwargs):
        # Runtime's scheduler speaks only Runtime errors; an installed
        # SDK refusal crosses this boundary as one.
        try:
            return invoke_host_clip_preview(**kwargs)
        except AstridSDKError as exc:
            raise ValidationError(str(exc)) from exc

    return runtime.register_clip_hosts(clip=invoke_host_clip_render, preview=preview_host)
