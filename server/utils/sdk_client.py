"""
The one way the server builds a Tallyfy SDK client (tallyfy/mcp#1545).

``TallyfySDK`` here is the SDK's own ``tallyfy.TallyfySDK``, with the server's
metrics request hook (``utils.sdk_metrics_patch.record_request``) registered on
every instance through the SDK's public ``add_request_hook``. It also refuses
a path with a ``.`` or ``..`` segment before anything is sent (#1701), because
an HTTP client works those out and the request goes to another path. It takes
exactly the SDK's arguments and behaves exactly as the SDK does otherwise.

Every module under ``server/`` imports ``TallyfySDK`` from here, never from
``tallyfy``, so every call it makes is counted in ``tallyfy_api_*`` and has its
path checked, whatever format the tool asked of an id. A module that must
build the SDK's own class instead (``connect_membership`` looks
``tallyfy.TallyfySDK`` up at call time) passes ``on_request=record_request``
itself. ``tests/unit/server/utils/test_sdk_client.py`` sweeps ``server/`` and
fails on a client built any other way.

The name is kept, rather than a ``make_sdk()`` function, so every tool keeps
its ``with TallyfySDK(api_key=..., base_url=...) as sdk:`` line and every test
that patches ``tools.<module>.TallyfySDK`` keeps working.
"""

import tallyfy

from utils.sdk_metrics_patch import record_request


class TallyfySDK(tallyfy.TallyfySDK):
    """``tallyfy.TallyfySDK`` with the server's metrics hook and path check."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.add_request_hook(record_request)

    def _build_url(self, endpoint: str) -> str:
        """The SDK's own URL. Every request, download and upload builds it here."""
        if not {".", ".."}.isdisjoint(endpoint.split("/")):
            raise ValueError(
                "An id in this call is not an id: it would send the request to another "
                "address. Nothing was sent to Tallyfy. Look the id up and call again."
            )
        return super()._build_url(endpoint)
