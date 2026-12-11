#!/usr/bin/env python3
"""Replay the conditional classical finite outer ledger for four-way wrap22 Compact64 and 72-opening research schedules."""
import json
from dataclasses import dataclass, replace
from fractions import Fraction
from math import ceil, log2


SAMPLER_ATOM = Fraction(37, 2**128)
FIELD_SIZE = 7 * 2**120 + 1


@dataclass(frozen=True)
class Oracle:
    domain_log: int
    dimension_log: int
    folds: int
    agreement_count: int
    multiplicity: int
    interpolation_y_degree: int
    queries: int
    query_work: int
    fold_work: int
    ood_work: int


# The agreement counts and interpolation supports are choices in the analysis.
# The domains, dimensions, folding schedule, query counts and work are fixed by the verifier.
ORACLES = (
    Oracle(32, 24, 1, 299482140, 6, 102, 19, 32, 29, 0),
    Oracle(32, 23, 4, 201783824, 11, 259, 17, 31, 30, 23),
    Oracle(31, 19, 4, 37663568, 6, 409, 12, 32, 29, 21),
    Oracle(32, 15, 4, 19571104, 1, 424, 9, 32, 27, 18),
    Oracle(32, 11, 5, 4194304, 2, 3025, 7, 32, 29, 19),
)


RESEARCH72 = (
    Oracle(32, 24, 1, 306016418, 5, 85, 19, 31, 27, 0),
    Oracle(32, 23, 4, 233469408, 2, 47, 17, 29, 28, 11),
    Oracle(31, 19, 4, 48318368, 1, 75, 13, 30, 28, 9),
    Oracle(28, 15, 4, 4270768, 1, 106, 12, 30, 27, 6),
    Oracle(25, 11, 5, 377472, 1, 151, 11, 30, 25, 3),
)

# Only OOD work changes in the protocol. The new supports tighten its analytical bound.
RESEARCH72_OOD_PLUS5 = (RESEARCH72[0],) + tuple(
    replace(oracle, agreement_count=a, multiplicity=m, interpolation_y_degree=b,
            ood_work=oracle.ood_work + 5)
    for oracle, (a, m, b) in zip(RESEARCH72[1:], (
        (210691904, 6, 147), (41271936, 3, 212), (3647952, 3, 300), (314560, 3, 433),
    ), strict=True)
)


def interpolation_certificate(n, k, agreement, multiplicity, y_degree, curve_degree):
    """Count admissible monomials, then apply DKT Lemma 4.3 at witness threshold k."""
    d = k - 1
    assert (FIELD_SIZE - 1) % n == 0 and 2 <= k <= agreement <= n
    assert d * y_degree < multiplicity * agreement and agreement**2 > n * d
    x_counts = [multiplicity * agreement - d * j for j in range(y_degree + 1)]
    local_counts = [multiplicity - j for j in range(min(y_degree + 1, multiplicity))]
    slope = sum(x_counts) - n * sum(local_counts)
    moment = (sum(j * v for j, v in enumerate(x_counts)) -
              n * sum(j * v for j, v in enumerate(local_counts)))
    assert slope > 0
    height = max(curve_degree * y_degree, curve_degree * moment // slope)
    variables = sum(count * (height + 1 - curve_degree * j) for j, count in enumerate(x_counts))
    equations = n * sum(count * (height + 1 - curve_degree * j) for j, count in enumerate(local_counts))
    assert variables > equations
    psi = 1 + (2*d - 1) * (2*y_degree - 1) + 2 * max(0, y_degree - 2*d - 1)
    joint_degree = curve_degree * y_degree + height * psi
    exceptional = ((2*y_degree - 1) * height + Fraction(n - d, agreement - d) * joint_degree
                   + curve_degree * (n - k) * y_degree)
    list_bound = min(y_degree, n * (agreement - d) // (agreement**2 - n*d))
    return ceil(exceptional), list_bound


def oracle_ledger(oracles, batch_work, external_work):
    terms = {}
    for i, oracle in enumerate(oracles):
        n, k = 2**oracle.domain_log, 2**oracle.dimension_log
        agreement = oracle.agreement_count
        assert agreement % (2**oracle.folds) == 0
        support = (oracle.multiplicity, oracle.interpolation_y_degree)
        _, list_bound = interpolation_certificate(n, k, agreement, *support, 1)
        if i == 0:
            exceptional, _ = interpolation_certificate(n, k, agreement, *support, 26)
            terms["batch"] = exceptional * SAMPLER_ATOM / 2**batch_work
            base_list = list_bound
        else:
            prev = oracles[i - 1]
            terms[f"ood_{i}"] = Fraction(k * list_bound**2, 2) * SAMPLER_ATOM / 2**oracle.ood_work
            terms[f"shift_{i}"] = (previous_agreement**prev.queries +
                                    list_bound * (prev.queries + 1) * SAMPLER_ATOM) / 2**prev.query_work
        for j in range(1, oracle.folds + 1):
            exceptional, next_list = interpolation_certificate(n >> j, k >> j, agreement >> j, *support, 1)
            terms[f"fold_{i}_{j}"] = (exceptional + 3*list_bound) * SAMPLER_ATOM / 2**oracle.fold_work
            list_bound = next_list
        previous_agreement = Fraction(agreement, n)
    terms["final"] = previous_agreement**oracles[-1].queries / 2**oracles[-1].query_work
    assert len(terms) == 28
    pcs = sum(terms.values())
    lookup_degree = 10 * (29 * 2**22 + 1311105 + 65536 + 524288)
    memory_degree = 6 * 2**22 + 33
    unground_degree = 3 * (sum(range(2, 22)) + 5*22) + 11 + 200 + 214 + 22 + 28
    gkr = base_list * SAMPLER_ATOM * (unground_degree + Fraction(lookup_degree + memory_degree, 2**external_work))
    combined = pcs + gkr
    return dict(stage_three_agreement=oracles[3].agreement_count, batching_work=batch_work, external_work=external_work,
                pcs_bits=-log2(pcs), gkr_bits=-log2(gkr), combined_bits=-log2(combined),
                below_target=combined < Fraction(1, 2**100), coefficient_at_target=float(2**100 * combined),
                terms={k: str(v) for k, v in terms.items()}, early_gkr=str(gkr))


def ledger(stage_three_agreement, batch_work, external_work):
    oracles = (*ORACLES[:3], replace(ORACLES[3], agreement_count=stage_three_agreement), ORACLES[4])
    return oracle_ledger(oracles, batch_work, external_work)


if __name__ == "__main__":
    results = [ledger(a, b, g) for a in (19571104, 17711840)
               for b, g in ((31, 20), (32, 20), (32, 21))]
    for profile, oracles in (("research72", RESEARCH72), ("research72_ood_plus5", RESEARCH72_OOD_PLUS5)):
        results.append(dict(profile=profile, **oracle_ledger(oracles, 32, 20)))
    print(json.dumps(results, indent=2))
