#!/usr/bin/env python3
"""Reproduce the pinned classical outer WHIR comparison. No prover or CUDA required."""

import argparse
import json
import sys
from pathlib import Path

AIRBENDER_CONFIG = "prover/src/gkr/prover_config/example_configs/soundcalc"
ETH_CONFIG = (
    "circuit_defs/unrolled_circuits/unified_reduced_machine_proth120_2_22/"
    "generated/prover_config_sec_100_ethproofs_soundcalc.json"
)
MODULUS = 7 * 2**120 + 1


def outer_terms(search, field, schedule, packed_columns, multiplicities):
    folds, rates, queries, query_work, fold_work, ood_work, batch_work = schedule
    whir = search.build(
        24, folds, queries, rates[1:], query_work,
        [[work] * steps for work, steps in zip(fold_work, folds)],
        ood_work, packed_columns, batch_work, rates[0], field=field,
    )
    regimes = {
        rate: search.JohnsonBoundRegime(field, explicit_m=m)
        for rate, m in zip(rates, multiplicities)
    }
    return whir.get_pcs_security_levels(search.Mixed(field, regimes))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("airbender", type=Path, help="Airbender checkout for the recorded review")
    args = parser.parse_args()
    sys.path.insert(0, str(args.airbender.resolve() / AIRBENDER_CONFIG))
    # Airbender's search driver checks the imported soundcalc Git revision.
    import l1_wrap
    import whir_schedule_search as search
    from soundcalc.common.fields import FieldParams

    compact = (
        [1, 4, 4, 4, 5], [8, 9, 12, 17, 21], [19, 17, 12, 9, 7],
        [32, 31, 32, 32, 32], [29, 30, 29, 27, 29], [23, 21, 18, 19], 31,
    )
    four_stage = (
        [1, 5, 6, 6], [8, 9, 10, 11], [19, 18, 14, 13],
        [31, 30, 32, 31], [27, 25, 31, 26], [10, 10, 4], 32,
    )
    fixed_fold_67 = (
        [1, 4, 4, 4, 5], [8, 9, 12, 15, 16], [19, 16, 12, 10, 10],
        [31, 32, 32, 31, 26], [27, 31, 32, 32, 30], [12, 10, 8, 5], 32,
    )
    fixed_fold_72 = (
        [1, 4, 4, 4, 5], [8, 9, 12, 13, 14], [19, 17, 13, 12, 11],
        [31, 29, 30, 30, 30], [27, 28, 28, 27, 25], [11, 9, 6, 3], 32,
    )
    eth = json.loads((args.airbender / ETH_CONFIG).read_text())
    rows = []
    for denominator in (MODULUS, 2**128 / 37):
        field = FieldParams("Proth120", MODULUS, 1, denominator, 120)
        levels = l1_wrap.certify(eth["whir_schedule"], eth["trace_len_log2"], 14, denominator)
        rows.append({"profile": "ethproofs", "denominator": denominator, "terms": levels["levels"]})
        search.HASH_SIZE_BITS = 256
        for profile, columns, multiplicities, schedule in (
            ("compact64-21-pack8", 14, [3] * 5, compact),
            ("compact64-22-pack4", 27, [3] * 5, compact),
            ("compact64-21-pack8-mixed", 14, [2, 2, 2, 1, 1], compact),
            ("compact64-22-pack4-four-stage-research", 27, [2, 1, 5, 4], four_stage),
            ("compact67-22-pack4-research", 27, [2, 3, 2, 1, 1], fixed_fold_67),
            ("compact72-22-pack4-research", 27, [2, 2, 1, 1, 1], fixed_fold_72),
        ):
            terms = outer_terms(search, field, schedule, columns, multiplicities)
            rows.append({"profile": profile, "denominator": denominator, "terms": terms})
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
