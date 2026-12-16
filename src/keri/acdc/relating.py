# -*- encoding: utf-8 -*-
"""
keri.acdc.relating module

Unary edge-Operator relations that need evidence beyond the two ACDCs an edge joins.

I2I, NI2I and E1E compare AIDs already fixed in the near and far SADs. DI2I asks
whether the near ACDC's issuer is a delegated AID of the far node's issuee, which
only the KELs between them can answer. Upstream keripy now answers that in
keri.core.eventing.delegationRefusal, which its v1 Verifier and v2 IPEX path share.
This module re-exports it so keri.acdc.edging, which upstream does not have yet
(WebOfTrust/keripy#1717), climbs the same way rather than keeping a second copy:
two encodings of one relation are how the evaluators came to disagree before
acdc.chaining existed.
"""

from ..core.eventing import delegationRefusal

__all__ = ["delegationRefusal"]
