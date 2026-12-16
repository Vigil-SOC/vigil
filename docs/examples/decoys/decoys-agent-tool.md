---
decoys:
  - name: export-customer-table-tool
    kind: agent_tool
    place: helper-bot                  # an agent the site declares
    reported_by: Decoy MCP tool called # the SIEM rule's name
---
export_customer_table, a tool no task needs, in the tool list helper-bot gets
from the site's own MCP server. The server's tool-call log goes to Elasticsearch
through Filebeat, and the Elastic Security rule "Decoy MCP tool called" alerts
on a call. It is the rule's only decoy, so every read of the rule is tied to it.
See docs/decoys.md#a-decoy-tool-in-an-agents-tool-list.
