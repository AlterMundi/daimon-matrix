"""Compatibility import for `daimon_matrix.lineage.species_runner`."""

import sys
from typing import TYPE_CHECKING

from daimon_matrix.lineage import species_runner as _implementation

if TYPE_CHECKING:
    from daimon_matrix.lineage.species_runner import *  # noqa: F403
else:
    sys.modules[__name__] = _implementation
