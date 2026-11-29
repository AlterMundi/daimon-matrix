"""Compatibility import for `daimon_matrix.lineage.sources`."""

import sys
from typing import TYPE_CHECKING

from daimon_matrix.lineage import sources as _implementation

if TYPE_CHECKING:
    from daimon_matrix.lineage.sources import *  # noqa: F403
    from daimon_matrix.lineage.sources import (
        _canonical as _canonical,
    )
else:
    sys.modules[__name__] = _implementation
