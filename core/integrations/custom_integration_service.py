"""Service for generating custom integrations with the assigned AI model."""

import hashlib
import json
import logging
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.config import vigil_path
from core.exceptions import NotFoundError, SOCError

logger = logging.getLogger(__name__)


# Strict allowlist for integration IDs. Anchored, lowercase, no path
# separators, no traversal. Closes the path-traversal-to-RCE chain in
# the 2026-05 disclosure where an ``integration_id`` of
# ``../../../proc/self/cwd/<pkg>`` was used to overwrite a runtime module.
_INTEGRATION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

# Server code is meant to be a single small MCP server module — anything
# bigger is almost certainly abuse.
_MAX_SERVER_CODE_BYTES = 256 * 1024


class InvalidIntegrationIdError(SOCError):
    """Raised when an integration_id fails validation."""

    status_code = 400


class ServerCodeTooLargeError(SOCError):
    """Raised when server_code is over ``_MAX_SERVER_CODE_BYTES``."""

    status_code = 400


def _validate_integration_id(integration_id: str) -> str:
    """Validate and return a safe integration_id.

    Raises ``InvalidIntegrationIdError`` on any input that could escape
    the custom-integrations directory.
    """
    if not isinstance(integration_id, str) or not _INTEGRATION_ID_RE.match(
        integration_id
    ):
        raise InvalidIntegrationIdError(
            "integration_id must match ^[a-z0-9][a-z0-9_-]{0,63}$"
        )
    return integration_id


def _sha256(code: str) -> str:
    # 16 hex characters: the trail blanks 32 or more as secret-shaped.
    return hashlib.sha256(code.encode("utf-8")).hexdigest()[:16]


def _record_change(actor, integration_id, verb, old_value, new_value) -> None:
    """Record a save or delete before it touches disk; a refused entry stops it."""
    from core.storage.config_service import get_config_service

    get_config_service(user_id=actor).record_audit(
        config_type="custom_integration",
        config_key=f"custom_integration:{integration_id}",
        action=verb,
        old_value=old_value,
        new_value=new_value,
    )


def _validate_secret_fields(integration_id: str, metadata: Dict[str, Any]) -> None:
    """Refuse password fields whose secrets-store key could name a platform secret.

    The key is ``<ID>_<FIELD>``; only a ``custom-`` id with plain field names
    keeps it inside the ``CUSTOM_`` namespace.
    """
    from core.integrations.integration_secrets import custom_secret_allowed

    fields = metadata.get("fields") if isinstance(metadata, dict) else None
    for field in fields if isinstance(fields, list) else []:
        if (
            isinstance(field, dict)
            and field.get("type") == "password"
            and not custom_secret_allowed(integration_id, field.get("name"))
        ):
            raise InvalidIntegrationIdError(
                "a Custom Integration with a password field needs an id starting "
                "with 'custom-' and field names of a-z, 0-9 and _"
            )


def _write_atomic(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class CustomIntegrationService:
    """Service for AI-powered custom integration generation."""

    def __init__(self):
        """Initialize the custom integration service."""
        self.custom_integrations_dir = vigil_path("custom_integrations").resolve()
        self.custom_integrations_dir.mkdir(parents=True, exist_ok=True)
        self.metadata_file = self.custom_integrations_dir / "metadata.json"

    def _server_path_for(self, integration_id: str) -> Path:
        """Return the validated absolute server file path for an integration.

        Validates the ID, builds the path under
        ``custom_integrations_dir``, resolves it, and verifies the
        result is still inside the base directory. Anything that
        traverses out (e.g. via a symlink within the base directory) is
        rejected.
        """
        integration_id = _validate_integration_id(integration_id)
        base = os.path.realpath(self.custom_integrations_dir)
        candidate = os.path.realpath(os.path.join(base, f"{integration_id}_server.py"))
        # The check stays inline so static analysis sees it guard the path.
        if not candidate.startswith(base + os.sep):
            raise InvalidIntegrationIdError(
                "integration path escapes custom_integrations directory"
            )
        return Path(candidate)

    async def generate_integration(
        self,
        documentation: str,
        integration_name: Optional[str] = None,
        category: str = "Custom",
        conversation_history: Optional[List[Dict[str, str]]] = None,
    ) -> Dict[str, Any]:
        """
        Generate a custom integration from API documentation with the assigned model.

        Args:
            documentation: API or MCP documentation text
            integration_name: Optional custom name for the integration
            category: Integration category
            conversation_history: Optional list of previous messages for interactive mode

        Returns:
            Dictionary with integration metadata and server code
        """
        try:
            from core.llm.oneshot import NoProviderConfigured, ReplyCutShort, complete

            system_prompt = "You are an expert at analyzing API documentation and generating Python MCP (Model Context Protocol) server code for security integrations."

            try:
                if conversation_history:
                    # Interactive mode - continue the conversation
                    last_message = conversation_history[-1]["content"]
                    context = (
                        conversation_history[:-1]
                        if len(conversation_history) > 1
                        else None
                    )
                    response = await complete(
                        message=last_message,
                        context=context,
                        system_prompt=system_prompt,
                        caller="integration_generator",
                    )
                else:
                    # Initial generation - create the analysis prompt
                    prompt = self._create_analysis_prompt(
                        documentation, integration_name, category
                    )
                    response = await complete(
                        message=prompt,
                        system_prompt=system_prompt,
                        caller="integration_generator",
                    )
            except NoProviderConfigured as e:
                return {"success": False, "error": str(e), "status": 503}
            except ReplyCutShort as e:
                return {"success": False, "error": str(e), "status": 502}

            # Check if Claude is asking questions or ready to generate
            if self._is_asking_questions(response):
                # Claude needs more information
                # Build the full conversation history
                if conversation_history:
                    full_history = conversation_history + [
                        {"role": "assistant", "content": response}
                    ]
                else:
                    full_history = [
                        {
                            "role": "user",
                            "content": self._create_analysis_prompt(
                                documentation, integration_name, category
                            ),
                        },
                        {"role": "assistant", "content": response},
                    ]

                return {
                    "success": True,
                    "needs_clarification": True,
                    "message": response,
                    "conversation_history": full_history,
                }

            # Parse Claude's response
            integration_data = self._parse_claude_response(response, category)

            if not integration_data:
                return {
                    "success": False,
                    "error": "Failed to parse the model's response. The documentation may be unclear or incomplete.",
                }

            # Generate integration ID
            integration_id = integration_data.get(
                "id", self._generate_id(integration_data["name"])
            )

            return {
                "success": True,
                "needs_clarification": False,
                "integration_id": integration_id,
                "integration_name": integration_data["name"],
                "metadata": integration_data["metadata"],
                "tools": integration_data.get("tools", []),
                "server_code": integration_data["server_code"],
                "message": f"Successfully generated custom integration '{integration_data['name']}'",
            }

        except Exception as e:
            logger.error(f"Error generating custom integration: {e}", exc_info=True)
            return {"success": False, "error": str(e)}

    def _create_analysis_prompt(
        self, documentation: str, integration_name: Optional[str], category: str
    ) -> str:
        """Create a prompt for Claude to analyze the documentation."""

        name_hint = (
            f"The integration should be named '{integration_name}'."
            if integration_name
            else ""
        )

        return f"""I need you to analyze the following API documentation and generate a complete MCP (Model Context Protocol) server integration for a security operations platform.

{name_hint}
Category: {category}

**Documentation:**
```
{documentation}
```

Please analyze this documentation and generate:

1. **Integration Metadata** (JSON format):
   - id: A unique identifier (lowercase, hyphens, e.g., "my-custom-api")
   - name: Human-readable name
   - category: "{category}"
   - description: Brief description (1-2 sentences)
   - functionality_type: One of: "Data Enrichment", "Detection", "Response", "Case Management", "Communication", "Utilities"
   - fields: Array of configuration fields needed (api_key, url, etc.)
     - Each field should have: name, label, type, required, placeholder, helpText
     - Types: text, password, url, number, boolean, select
   - docs_url: Official documentation URL (if available)

2. **Tools**: a list of the MCP tools the server code exposes, each with name and description (one line)

3. **MCP Server Code** (Python):
   - Complete, production-ready MCP server implementation
   - Follow the Vigil SOC patterns
   - Include proper error handling
   - Load configuration with
     `from core.integrations._base.config import missing, resolve_fields`, then
     `resolve_fields("<integration-id>", ["field", ...])`. Never read a
     credential from `get_integration_config` — secrets are stripped before
     that store is written, so it always returns None for them.
   - Define tools based on the API's capabilities
   - Each tool should have a clear name, description, and input schema

**Important Guidelines:**
- Extract the most useful API endpoints and create MCP tools for them
- Focus on security-relevant operations (search, analyze, query, enrich, etc.)
- Use descriptive tool names (e.g., "search_threats", "get_ip_info", "analyze_file")
- Include proper authentication handling
- Add comprehensive error messages
- Follow Python best practices and type hints

**Response Format:**
Please respond with a JSON object containing:
```json
{{
  "id": "custom-integration-id",
  "name": "Integration Name",
  "metadata": {{
    "id": "custom-integration-id",
    "name": "Integration Name",
    "category": "{category}",
    "description": "Description",
    "functionality_type": "Data Enrichment",
    "fields": [
      {{
        "name": "api_key",
        "label": "API Key",
        "type": "password",
        "required": true,
        "placeholder": "Your API key",
        "helpText": "Get your API key from..."
      }}
    ],
    "docs_url": "https://..."
  }},
  "tools": [
    {{"name": "search_threats", "description": "One line on what the tool does"}}
  ],
  "server_code": "# Complete Python MCP server code here..."
}}
```

Make sure the server_code is a complete, runnable Python file that follows this structure:

```python
\"\"\"MCP Server for [Integration Name] integration.\"\"\"

import asyncio
import logging
import json
from typing import Any, Optional
from mcp.server.models import InitializationOptions
import mcp.types as types
from mcp.server import NotificationOptions, Server
import mcp.server.stdio

# Add any necessary imports for the API client

logger = logging.getLogger(__name__)

def get_config():
    \"\"\"Get integration configuration, credentials included.\"\"\"
    try:
        from core.integrations._base.config import resolve_fields
        config = resolve_fields('integration-id', ['api_key'])  # every field name
        return config
    except Exception as e:
        logger.error(f"Error loading config: {{e}}")
        return {{}}

async def handle_list_tools() -> list[types.Tool]:
    \"\"\"List available tools.\"\"\"
    return [
        types.Tool(
            name="tool_name",
            description="Tool description",
            inputSchema={{
                "type": "object",
                "properties": {{
                    "param": {{
                        "type": "string",
                        "description": "Parameter description"
                    }}
                }},
                "required": ["param"]
            }}
        )
    ]

async def handle_call_tool(
    name: str, arguments: dict | None
) -> list[types.TextContent | types.ImageContent | types.EmbeddedResource]:
    \"\"\"Handle tool execution requests.\"\"\"

    config = get_config()

    if not config:
        return [types.TextContent(
            type="text",
            text=json.dumps({{
                "error": "Integration not configured",
                "message": "Please configure in Settings > Integrations"
            }}, indent=2)
        )]

    try:
        if name == "tool_name":
            # Implementation here
            result = {{"result": "data"}}
            return [types.TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        raise ValueError(f"Unknown tool: {{name}}")

    except Exception as e:
        logger.error(f"Error in tool {{name}}: {{e}}")
        return [types.TextContent(
            type="text",
            text=json.dumps({{
                "error": str(e),
                "tool": name
            }}, indent=2)
        )]

async def _on_list_tools(_ctx, _params):
    return types.ListToolsResult(tools=await handle_list_tools())

async def _on_call_tool(_ctx, params):
    try:
        content = await handle_call_tool(params.name, params.arguments)
    except Exception as exc:
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=str(exc))],
            is_error=True,
        )
    return types.CallToolResult(content=content)

server = Server(
    "integration-id-server",
    on_list_tools=_on_list_tools,
    on_call_tool=_on_call_tool,
)

async def main():
    \"\"\"Run the MCP server.\"\"\"
    async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            InitializationOptions(
                server_name="integration-id-server",
                server_version="0.1.0",
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(),
                    experimental_capabilities={{}},
                ),
            ),
        )

if __name__ == "__main__":
    asyncio.run(main())
```

Analyze the documentation carefully and generate the most useful integration possible.

**IMPORTANT**: If the documentation is unclear, incomplete, or you need clarification on:
- Which endpoints to prioritize
- Authentication details
- Parameter meanings
- Response formats
- Error handling requirements

Ask me specific questions BEFORE generating the code. Start your response with "I have some questions:" and list your questions.

Only generate the JSON response when you have enough information to create a complete, production-ready integration."""

    def _is_asking_questions(self, response: str) -> bool:
        """Check if Claude is asking for clarification instead of generating code."""
        question_indicators = [
            "I have some questions:",
            "Could you clarify",
            "I need more information",
            "Can you provide",
            "Which endpoints",
            "What authentication",
            "Before I generate",
        ]

        # If response contains question indicators and doesn't contain JSON, it's asking questions
        has_questions = any(
            indicator.lower() in response.lower() for indicator in question_indicators
        )
        has_json = "```json" in response or '"metadata"' in response

        return has_questions and not has_json

    def _parse_claude_response(
        self, response: str, category: str
    ) -> Optional[Dict[str, Any]]:
        """Parse Claude's response to extract integration data."""
        try:
            # Try to find JSON in the response
            # Look for code blocks first
            json_match = re.search(
                r"```(?:json)?\s*(\{.*?\})\s*```", response, re.DOTALL
            )

            if json_match:
                json_str = json_match.group(1)
            else:
                # Try to find raw JSON
                json_match = re.search(
                    r'\{.*"metadata".*"server_code".*\}', response, re.DOTALL
                )
                if json_match:
                    json_str = json_match.group(0)
                else:
                    logger.error("Could not find JSON in Claude's response")
                    return None

            # Parse JSON
            data = json.loads(json_str)

            # Validate structure
            if not all(
                key in data for key in ["id", "name", "metadata", "server_code"]
            ):
                logger.error("Missing required fields in Claude's response")
                return None

            # Ensure metadata has the category
            data["metadata"]["category"] = category
            # A Custom Integration's id is always custom-: its secrets are stored
            # under <ID>_<FIELD>, which must stay out of the platform's names.
            raw_id = str(data["id"])
            if not raw_id.startswith("custom-"):
                data["id"] = self._generate_id(raw_id)
                data["metadata"]["id"] = data["id"]

            # Optional: names and descriptions of the tools the code exposes
            tools = data.get("tools")
            data["tools"] = [
                {"name": str(t["name"]), "description": str(t.get("description") or "")}
                for t in (tools if isinstance(tools, list) else [])
                if isinstance(t, dict) and t.get("name")
            ]

            return data

        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse JSON from Claude's response: {e}")
            return None
        except Exception as e:
            logger.error(f"Error parsing Claude's response: {e}", exc_info=True)
            return None

    def _generate_id(self, name: str) -> str:
        """Generate an integration ID from a name."""
        # Convert to lowercase, replace spaces with hyphens
        integration_id = name.lower().replace(" ", "-")
        # Remove non-alphanumeric characters (except hyphens)
        integration_id = re.sub(r"[^a-z0-9-]", "", integration_id)
        # Remove consecutive hyphens
        integration_id = re.sub(r"-+", "-", integration_id)
        # Strip leading/trailing hyphens
        integration_id = integration_id.strip("-")

        # Add custom prefix
        return f"custom-{integration_id}"

    async def save_integration(
        self,
        integration_id: str,
        metadata: Dict[str, Any],
        server_code: str,
        actor: str,
    ) -> Dict[str, Any]:
        """Save a generated custom integration, recorded on the trail as ``actor``.

        Validates ``integration_id`` and the resolved write path so a
        crafted ID can't escape ``custom_integrations_dir``. The
        response carries only the integration_id, never an absolute
        filesystem path.
        """
        server_file = self._server_path_for(integration_id)
        _validate_secret_fields(integration_id, metadata)
        if len(server_code.encode("utf-8")) > _MAX_SERVER_CODE_BYTES:
            raise ServerCodeTooLargeError(
                f"server_code exceeds {_MAX_SERVER_CODE_BYTES} byte limit"
            )

        all_metadata = self._load_metadata()
        _record_change(
            actor,
            integration_id,
            "update" if integration_id in all_metadata else "create",
            self._snapshot(all_metadata, integration_id, server_file),
            {"metadata": metadata, "code_sha256": _sha256(server_code)},
        )
        _write_atomic(server_file, server_code)

        init_file = self.custom_integrations_dir / "__init__.py"
        if not init_file.exists():
            init_file.write_text('"""Custom integrations directory."""\n')

        all_metadata[integration_id] = {
            **metadata,
            "created_at": datetime.now().isoformat(),
            "is_custom": True,
        }
        self._save_metadata(all_metadata)

        logger.info(f"Saved custom integration '{integration_id}'")

        return {
            "success": True,
            "message": f"Custom integration '{integration_id}' saved successfully",
            "integration_id": integration_id,
        }

    def list_custom_integrations(self) -> List[Dict[str, Any]]:
        """
        List all custom integrations.

        Returns:
            List of custom integration metadata
        """
        return list(self._load_metadata().values())

    async def delete_integration(
        self, integration_id: str, actor: str
    ) -> Dict[str, Any]:
        """Delete a custom integration, recorded on the trail as ``actor``."""
        server_file = self._server_path_for(integration_id)

        all_metadata = self._load_metadata()

        if integration_id not in all_metadata:
            raise NotFoundError(f"Integration '{integration_id}' not found")

        _record_change(
            actor,
            integration_id,
            "delete",
            self._snapshot(all_metadata, integration_id, server_file),
            None,
        )
        del all_metadata[integration_id]
        self._save_metadata(all_metadata)

        if server_file.exists():
            server_file.unlink()

        logger.info(f"Deleted custom integration '{integration_id}'")

        return {
            "success": True,
            "message": f"Custom integration '{integration_id}' deleted successfully",
        }

    async def validate_integration(self, integration_id: str) -> Dict[str, Any]:
        """Validate a custom integration's server code."""
        server_file = self._server_path_for(integration_id)
        if not server_file.exists():
            raise NotFoundError(f"Integration '{integration_id}' not found")

        code = server_file.read_text()
        try:
            compile(code, str(server_file), "exec")
            syntax_valid = True
            syntax_error = None
        except SyntaxError as e:
            syntax_valid = False
            syntax_error = str(e)

        has_server_init = "Server(" in code
        has_list_tools = "on_list_tools" in code
        has_call_tool = "on_call_tool" in code
        has_main = "async def main():" in code

        validation_checks = {
            "syntax_valid": syntax_valid,
            "has_server_init": has_server_init,
            "has_list_tools": has_list_tools,
            "has_call_tool": has_call_tool,
            "has_main": has_main,
        }

        all_valid = all(validation_checks.values())

        return {
            "success": True,
            "valid": all_valid,
            "checks": validation_checks,
            "syntax_error": syntax_error,
        }

    @staticmethod
    def _snapshot(
        all_metadata, integration_id, server_file
    ) -> Optional[Dict[str, Any]]:
        """What the trail keeps of a saved integration: its metadata and a code hash."""
        if integration_id not in all_metadata:
            return None
        return {
            "metadata": all_metadata[integration_id],
            "code_sha256": (
                _sha256(server_file.read_text()) if server_file.exists() else None
            ),
        }

    def _load_metadata(self) -> Dict[str, Any]:
        """Load custom integrations metadata."""
        if not self.metadata_file.exists():
            return {}
        return json.loads(self.metadata_file.read_text())

    def _save_metadata(self, metadata: Dict[str, Any]) -> None:
        """Save custom integrations metadata."""
        _write_atomic(self.metadata_file, json.dumps(metadata, indent=2))
