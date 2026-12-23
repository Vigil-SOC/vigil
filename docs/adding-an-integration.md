# Adding an integration

An integration is one folder, `core/integrations/<name>/`. Nothing outside it
lists the folder: the backend finds its descriptor and the daemon finds its
adapter by scanning `core/integrations/*/`. Folders whose name starts with `_`
(`_base`) are skipped.

## The folder

```
core/integrations/acme/
  __init__.py
  descriptor.py   # required: what the integration is, and its tool servers
  adapter.py      # optional: how the daemon pulls its alerts
```

### `descriptor.py`

Calls `register_descriptor` once at import:

```python
from core.integrations._base.descriptor import (
    IntegrationDescriptor,
    IntegrationField,
    register_descriptor,
)

ACME = register_descriptor(
    IntegrationDescriptor(
        id="acme",
        category="EDR",
        fields=(
            IntegrationField("url"),
            IntegrationField("token", secret=True),
        ),
    )
)
```

`fields` is the complete list of settings: the config resolver returns only
what the descriptor declares. A `secret=True` field is kept in the secret
store, under `<ID>_<FIELD>` (`ACME_TOKEN`), never in plaintext config.

A descriptor that fails to import raises on purpose rather than being skipped:
a vendor left silently unregistered would have its secret fields saved in
plaintext.

The Settings card and form still come from
`clients/web/src/config/integrations.ts`; serving them from the descriptor is
separate work, and its section joins this page when it lands.

### `adapter.py` (optional)

Present only when the daemon should poll the integration for alerts. It calls
`register_adapter` once at import with a factory. The factory, called with
nothing, builds the integration's own adapter; called with an instance id, it
builds that instance's.

```python
from typing import Any, Dict, Optional

from core.config import is_integration_enabled
from core.federation.contract import FederationAdapter, FetchResult, register_adapter


class AcmeAdapter:
    name = "acme"            # registry key and federation source id
    integration_id = "acme"  # the descriptor id this adapter polls

    def __init__(self, instance: Optional[str] = None) -> None:
        if instance:
            self.name = self.integration_id = instance

    def is_configured(self) -> bool:
        return is_integration_enabled(self.integration_id)

    def default_interval(self) -> int:
        return 300

    async def fetch(self, *, cursor: Dict[str, Any], max_items: int) -> FetchResult:
        ...  # an empty cursor means "from now": never backfill


def _factory(instance: Optional[str] = None) -> FederationAdapter:
    return AcmeAdapter(instance)


register_adapter(AcmeAdapter.name, _factory)
```

Set `integration_id` to the descriptor id whenever the registry key differs
from it (`elastic` polls `elastic-siem`): instances and Test find the adapter
through it.

An adapter that fails to import is logged with its traceback and skipped; the
other adapters still poll.

Once the integration is enabled, the daemon seeds its federation source and
polls it. No other file needs an edit.

### Test

An integration with an adapter and no bespoke check gets a default Test: one
`fetch` from an empty cursor with `max_items=1`, storing nothing. A 401 or 403
reads as a rejected credential; any other HTTP error, or no answer, as
unreachable. An adapter that reports `is_configured()` false is not checked.
For a stricter Test, add a check to `_CHECKS` in
`core/integrations/credential_check.py`; a bespoke check always wins.

### What the folder may import

Keep the folder to the integration contract:

- `core.federation.contract`: `FetchResult`, `FederationAdapter`,
  `register_adapter`
- `core.integrations._base.descriptor`: `IntegrationDescriptor`,
  `IntegrationField`, `register_descriptor`
- `core.integrations.http_feed.adapter.feed_finding`, to turn a record shaped
  like the [HTTP feed contract](http-feed.md) into a finding

## Shipping it

Both images copy `core/` whole (`infra/docker/Dockerfile.backend` and
`infra/docker/Dockerfile.daemon`), so a new folder ships on the next build of
both.

The scan reads the image's own `core/integrations` and nothing else. There is
no setting, environment variable or path for loading an integration from
outside the image: an out-of-tree integration means copying its folder into
`core/integrations/` and rebuilding.

## A tool server

A tool server for agents is defined on the descriptor, as `mcp_servers`: each
server name maps to its entry, written unsubstituted the way `mcp-config.json`
writes one (`command`/`args`/`cwd`/`env` for a launch, `url`/`headers`/`oauth`
for a remote server). `mcp_server_names` is derived from its keys.
`catalog_entries` in `core/integrations/_base/descriptor.py` builds the
catalogue from every descriptor's `mcp_servers`, then the few entries still in
`mcp-config.json`; a name defined in both places stops the backend at startup.

A remote entry's `url` and `headers` may hold `${<ID>_<FIELD>}` placeholders,
filled at each connect by `remote_target` in
`core/integrations/mcp/service.py`. That reads the secret store, then the
environment, and nothing else: a placeholder resolves from a saved setting
only when that field is `secret=True`. That is why Splunk's official server
(`splunk-mcp` in `core/integrations/splunk/descriptor.py`) declares its `url`
secret, so `${SPLUNK_MCP_URL}` is filled from what Settings saved.

```python
ACME = register_descriptor(
    IntegrationDescriptor(
        id="acme",
        category="EDR",
        mcp_servers={
            "acme": {
                "url": "${ACME_URL}",
                "headers": {"Authorization": "Bearer ${ACME_TOKEN}"},
            },
        },
        fields=(
            IntegrationField("url", secret=True),
            IntegrationField("token", secret=True),
        ),
    )
)
```

A tool server can also be **a declared source**: `sources/<name>.md` in the
declared directory, with a literal https `url` and `{{field}}` credentials (see
`core/sources.py`). It needs no code and no rebuild.
