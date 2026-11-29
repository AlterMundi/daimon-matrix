"""Compatibility import for `daimon_core.canonical`."""

import sys
from typing import TYPE_CHECKING

from daimon_core import canonical as _implementation

if TYPE_CHECKING:
    from daimon_core.canonical import *  # noqa: F403
else:
    sys.modules[__name__] = _implementation
