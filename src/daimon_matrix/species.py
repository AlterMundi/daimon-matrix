"""Compatibility import for `daimon_matrix.lineage.species`."""

import sys
from typing import TYPE_CHECKING

from daimon_matrix.lineage import species as _implementation

if TYPE_CHECKING:
    from daimon_matrix.lineage.species import *  # noqa: F403
    from daimon_matrix.lineage.species import (
        _bundle_manifest as _bundle_manifest,
    )
else:
    sys.modules[__name__] = _implementation
