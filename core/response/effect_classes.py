"""Effect classes, loosest first (#3304), and the one loosening rule.

Its own module so ``core.intent`` reads them without importing the ceiling,
which would pull ``core.federation`` under ``core.ingestion``.
"""

from typing import Optional

# A name with no row is unclassified.
READ = "read"
READ_UNVERIFIED = "read_unverified"
REVERSIBLE = "reversible"
IRREVERSIBLE = "irreversible"
EFFECT_CLASSES = (READ, READ_UNVERIFIED, REVERSIBLE, IRREVERSIBLE)


def loosens(before: Optional[str], after: str) -> bool:
    """Classifying an unclassified name counts as loosening."""
    return before is None or EFFECT_CLASSES.index(after) < EFFECT_CLASSES.index(before)
