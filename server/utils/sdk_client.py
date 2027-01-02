"""
The one way the server builds a Tallyfy SDK client (tallyfy/mcp#1545).

``TallyfySDK`` here is the SDK's own ``tallyfy.TallyfySDK``, with the server's
metrics request hook (``utils.sdk_metrics_patch.record_request``) registered on
every instance through the SDK's public ``add_request_hook``. It also refuses
a path with a ``.`` or ``..`` segment before anything is sent (#1701), because
an HTTP client works those out and the request goes to another path. And it does
not send a change again when Tallyfy took long to say that the records are busy
(``_sleep_before_retry``). It takes exactly the SDK's arguments and behaves
exactly as the SDK does otherwise.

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
from tallyfy.core import WRITE_CONTENDED_CODE

from utils.sdk_metrics_patch import record_request

# After a busy answer that took longer than this, in seconds, a change is not sent again.
LONGEST_BUSY_ANSWER_TO_SEND_AGAIN = 5


class TallyfySDK(tallyfy.TallyfySDK):
    """``tallyfy.TallyfySDK`` with the server's metrics hook, path check and limit on busy records."""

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

    def _sleep_before_retry(self, attempt, reason, response=None):
        """The SDK's own wait before it sends a request again, except after a slow busy answer.

        Tallyfy answers 503 with the code WRITE_CONTENDED when another change holds the same
        records. It has then tried for up to about 21 seconds itself (api-v2
        ``app/Support/TransactionRetry.php``), and nothing new was made. The SDK sends the change
        up to three times more, so the call could take about 88 seconds. The chat waits 45 seconds
        for a tool (``DEFAULT_MCP_CLIENT_TIMEOUT`` in ``host/client/config.py``). It would give up
        and not know that the change is still being tried, and the model could then make the same
        record twice. So after a slow answer the error goes back at once. A quick one is a deadlock
        that is over by then, and the change is sent again.
        """
        if response is not None and response.elapsed.total_seconds() > LONGEST_BUSY_ANSWER_TO_SEND_AGAIN:
            busy = _busy_records(response)
            if busy:
                raise busy
        super()._sleep_before_retry(attempt, reason, response)


def _busy_records(response):
    """The error the SDK raises for a 503 WRITE_CONTENDED, or None for any other answer."""
    try:
        answer = response.json()
    except ValueError:
        return None
    said = answer.get("message") if isinstance(answer, dict) else None
    error = tallyfy.TallyfyError(
        f"API request failed with status {response.status_code}: {said}",
        status_code=response.status_code, response_data=answer,
    )
    return error if error.code == WRITE_CONTENDED_CODE else None
