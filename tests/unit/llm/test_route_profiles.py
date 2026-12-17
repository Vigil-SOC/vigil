"""Shipped route profiles for provider-specific request shapes."""

from core.llm.target import SiteLayer, parse_site_text, route_profile, shipped_profile


def test_lemonade_offers_only_the_required_tool():
    profile = shipped_profile("lemonade", "Qwen3-32B-GGUF")

    assert profile["forced_tool"]["value"] == "only_tool"
    assert profile["forced_tool"]["layer"] == "shipped"
    assert "named-function tool_choice" in profile["forced_tool"]["claim"]


def test_lemonade_profile_is_keyed_to_the_preset_name():
    profile = shipped_profile("lan-lemonade", "Qwen3-32B-GGUF")

    assert profile["forced_tool"]["value"] == "tool_choice"
    assert profile["forced_tool"]["layer"] == "default"


def test_site_layer_can_override_the_lemonade_profile():
    site = SiteLayer(
        entries=tuple(parse_site_text("""
- provider: lemonade
  model: "*"
  shapes:
    forced_tool:
      value: tool_choice
      claim: This Lemonade backend honours a named-function tool_choice.
""")),
        error=None,
        at=0.0,
    )

    profile = route_profile("lemonade", "Qwen3-32B-GGUF", site=site)

    assert profile["forced_tool"]["value"] == "tool_choice"
    assert profile["forced_tool"]["layer"] == "site"
