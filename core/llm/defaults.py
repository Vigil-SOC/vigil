"""Central default values for Vigil.

Import from here rather than scattering literals across the codebase.
All values are overridable via environment variables so operator deployments
can change them without code changes.
"""

# No fallback model lives here: with no model assigned in Settings, callers
# refuse (no_llm_provider_configured) rather than guess a vendor's id.

# The reasoning effort a model assignment may set (``settings.effort``).
EFFORT_LEVELS = ("low", "medium", "high", "xhigh", "max")
