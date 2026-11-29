"""Compatibility import for `daimon_core.identity`."""

import sys
from typing import TYPE_CHECKING

from daimon_core import identity as _implementation

if TYPE_CHECKING:
    from daimon_core.identity import *  # noqa: F403
    from daimon_core.identity import (
        DOMAINS as DOMAINS,
    )
    from daimon_core.identity import (
        aggregate_recovery as aggregate_recovery,
    )
    from daimon_core.identity import (
        create_embodiment_credential_v2 as create_embodiment_credential_v2,
    )
    from daimon_core.identity import (
        create_recovery_authorization_share as create_recovery_authorization_share,
    )
    from daimon_core.identity import (
        create_recovery_possession_share as create_recovery_possession_share,
    )
    from daimon_core.identity import (
        create_synthetic_genesis_in_process as create_synthetic_genesis_in_process,
    )
    from daimon_core.identity import (
        create_synthetic_recovery_in_process as create_synthetic_recovery_in_process,
    )
    from daimon_core.identity import (
        credential_covers_deadline as credential_covers_deadline,
    )
    from daimon_core.identity import (
        prepare_recovery as prepare_recovery,
    )
    from daimon_core.identity import (
        validate_validity as validate_validity,
    )
    from daimon_core.identity import (
        validity_attenuates as validity_attenuates,
    )
    from daimon_core.identity import (
        validity_contains as validity_contains,
    )
else:
    sys.modules[__name__] = _implementation
