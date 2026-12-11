#!/usr/bin/env python3
"""
BC-MFA Reproducibility Artifact
-------------------------------
Verifies all analytical formulas, worked example (Fig. 3), response divergence
(Eq. 3), server-side synthesis/evaluation microbenchmark, one-time-code and
account-budget baselines, exact two-round same-secret guessing, and the 5,000-trial
rational-adversary Monte Carlo intersection + MAP forgery analysis with 95%
Wilson confidence intervals (Table III) for:

  "Blind Cognitive Multi-Factor Authentication Architecture for Untrusted Web
   and Mobile Endpoints under OpenID Connect"
  Carlos André Sousa, ISPGAYA (2026/2027)

Requires only the Python 3 standard library.
Fixed PRNG seeds: 2026 (intersection) / 2027 (MAP forgery)
"""

import collections
import itertools
import math
import random
import statistics
import time

SEED = 2026
TRIALS = 5000
DIVERGENCE_PAIRS = 200_000
BENCH_ITERS = 100_000
TWO_ROUND_PAIRS = 500
ACCOUNT_FAILURE_BUDGETS = (2, 4, 6, 10)


def wilson_ci_95(successes: int, n: int) -> tuple[float, float]:
    """Compute exact 95% Wilson score confidence interval (percentages)."""
    z = 1.959963984540054
    p = successes / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return max(0.0, (center - half) * 100.0), min(100.0, (center + half) * 100.0)

QUADS = [
    [(0, 0), (0, 1), (1, 0), (1, 1)],  # Q1
    [(0, 2), (0, 3), (1, 2), (1, 3)],  # Q2
    [(2, 0), (2, 1), (3, 0), (3, 1)],  # Q3
    [(2, 2), (2, 3), (3, 2), (3, 3)],  # Q4
]
HALVES = [
    [(r, c) for r in range(2) for c in range(4)],
    [(r, c) for r in range(2, 4) for c in range(4)],
]
OFFSETS_NO_ZERO = [(r, c) for r in range(4) for c in range(4) if (r, c) != (0, 0)]
ALL_PATHS = list(itertools.permutations(OFFSETS_NO_ZERO, 4))


def verify_entropies() -> None:
    """Verify Eq. (1) challenge matrix Shannon entropies (Section IV-B)."""
    h_full = 16 * math.log2(36)
    h_d4_unconstrained = math.log2(math.comb(36, 4)) + math.log2(
        math.factorial(16) / (math.factorial(4) ** 4)
    )
    h_d4_quad = math.log2(math.comb(36, 4)) + 4 * math.log2(math.factorial(4))
    h_d2_half = math.log2(math.comb(36, 8)) + 2 * math.log2(math.factorial(8))

    print("=== 1. Challenge Matrix Entropies (Eq. 1) ===")
    print(f"BC-MFA quadrant-balanced (d=L=4): {h_d4_quad:.2f} bits")
    print(f"Half-balanced (d=L=2):            {h_d2_half:.2f} bits")
    print(f"Unconstrained multiset (d=4):     {h_d4_unconstrained:.2f} bits")
    print(f"Unconstrained i.i.d. (36^16):     {h_full:.2f} bits")
    print(f"Valid non-zero paths Omega:       {len(ALL_PATHS):,} (15!/11!)")
    print(f"Full secret space L*Omega (L=4):  {4 * len(ALL_PATHS):,} ({math.log2(4 * len(ALL_PATHS)):.2f} bits)")

    # Exact response distribution over {3 x N_ch, 4 x s1, 4 x s2, 4 x s3} (distinct non-zero cells)
    resp_counts = {}
    for r in itertools.product(range(4), repeat=4):
        rem = [3, 4, 4, 4]
        w = 1
        for s in r:
            w *= rem[s]
            rem[s] -= 1
        resp_counts[r] = w
    total = sum(resp_counts.values())
    max_w = max(resp_counts.values())
    p_max = max_w / total
    h_min = -math.log2(p_max)
    h_shannon = -sum((w / total) * math.log2(w / total) for w in resp_counts.values() if w > 0)
    p2_max = 1.0 - (1.0 - p_max) ** 2
    exact_e_c1 = sum((w / total) * (4 * w) for w in resp_counts.values())
    exact_sd_c1 = math.sqrt(sum((w / total) * ((4 * w - exact_e_c1) ** 2) for w in resp_counts.values()))
    print(f"Blind online guessing (k=0):      max {max_w}/{total} = {p_max*100:.2f}% (1/{1/p_max:.1f}), "
          f"H_inf={h_min:.2f} bits, H={h_shannon:.2f} bits, 2-attempt={p2_max*100:.2f}% "
          f"(two independent secrets H_inf={2*h_min:.2f} bits)")
    print(f"Exact closed-form k=1 (4,4):      E[|C_1|]={exact_e_c1:.2f}, SD={exact_sd_c1:.2f}")
    c1_dist = collections.Counter()
    for w in resp_counts.values():
        if w:
            c1_dist[4 * w] += w / total
    print("Exact |C_1| distribution:         "
          + ", ".join(f"{size}: {p*100:.2f}%" for size, p in sorted(c1_dist.items())))

    otc_bits = 4 * math.log2(36)
    print(f"Baseline memorized one-time code: 36^4 = {36**4:,} ({otc_bits:.2f} bits, 1/{36**4:,} per guess)")
    print("Account-level failure budget A (cumulative blind success 1-(1-p)^A):")
    for a in ACCOUNT_FAILURE_BUDGETS:
        print(f"  A={a:2d}: {(1.0 - (1.0 - p_max) ** a) * 100:.2f}%")
    print()


def verify_worked_example() -> None:
    """Verify Fig. 3 worked 4x4 toroidal matrix example (Section IV-B)."""
    grid = [
        ["M", "7", "3", "K"],
        ["K", "3", "7", "M"],
        ["7", "K", "M", "3"],
        ["3", "M", "K", "7"],
    ]
    for idx, q in enumerate(QUADS, 1):
        assert sorted(grid[r][c] for r, c in q) == ["3", "7", "K", "M"], f"Q{idx} unbalanced"

    r0, c0 = 0, 3  # Anchor N_ch = 'K' inside Q2
    assert grid[r0][c0] == "K"
    offsets = [(0, 1), (1, 2), (2, 1), (3, 3)]
    response = "".join(grid[(r0 + dr) % 4][(c0 + dc) % 4] for dr, dc in offsets)
    assert response == "M37K", f"Unexpected response: {response}"
    print("=== 2. Worked Example (Fig. 3) ===")
    print(f"Anchor K in Q2 -> (0,3); offsets {offsets} -> R_t = '{response}' [VERIFIED]\n")


def gen_grid_quad(syms, rng=random):
    grid = [[0] * 4 for _ in range(4)]
    anchors = []
    for q in QUADS:
        s = list(syms)
        rng.shuffle(s)
        for (r, c), ch in zip(q, s):
            grid[r][c] = ch
            if ch == syms[0]:
                anchors.append((r, c))
    return grid, anchors


def gen_grid_half(syms, rng=random):
    grid = [[0] * 4 for _ in range(4)]
    anchors = []
    for h in HALVES:
        s = list(syms)
        rng.shuffle(s)
        for (r, c), ch in zip(h, s):
            grid[r][c] = ch
            if ch == syms[0]:
                anchors.append((r, c))
    return grid, anchors


def gen_grid_d1(syms, rng=random):
    grid = [[0] * 4 for _ in range(4)]
    s = list(syms)
    rng.shuffle(s)
    anchor = None
    for idx, ch in enumerate(s):
        r, c = divmod(idx, 4)
        grid[r][c] = ch
        if ch == syms[0]:
            anchor = [(r, c)]
    return grid, anchor


def eval_path(grid, r0, c0, path):
    return tuple(grid[(r0 + dr) % 4][(c0 + dc) % 4] for dr, dc in path)


def map_guess(surviving, grid, anchors, rng):
    """Select maximum a posteriori (plurality-vote) response across surviving C_k."""
    counts = collections.Counter()
    for q, p in surviving:
        ar, ac = anchors[q]
        counts[eval_path(grid, ar, ac, p)] += 1
    max_v = max(counts.values())
    best = [resp for resp, v in counts.items() if v == max_v]
    return rng.choice(best)


def simulate_next_session_forgery(surviving, true_q, true_p, gen_fn, syms, rng):
    """Evaluate 1-attempt and 2-attempt MAP forgery with negative-feedback pruning."""
    # Attempt 1 on fresh challenge matrix M_{k+1}
    g1, a1 = gen_fn(syms, rng)
    true_r1 = eval_path(g1, a1[true_q][0], a1[true_q][1], true_p)
    guess1 = map_guess(surviving, g1, a1, rng)
    if guess1 == true_r1:
        return True, True

    # Negative-feedback pruning: eliminate candidates that predicted rejected guess1
    pruned = [
        (q, p)
        for (q, p) in surviving
        if eval_path(g1, a1[q][0], a1[q][1], p) != guess1
    ]
    # Attempt 2 on fresh retry matrix M'_{k+1}
    g2, a2 = gen_fn(syms, rng)
    true_r2 = eval_path(g2, a2[true_q][0], a2[true_q][1], true_p)
    guess2 = map_guess(pruned, g2, a2, rng)
    return False, (guess2 == true_r2)


def run_mc_regime(label, gen_fn, L, n_syms):
    """Simulate a rational consistent adversary tracking (q, path) across k=1..4."""
    random.seed(SEED)
    forge_rng = random.Random(SEED + 1)
    syms = list(range(n_syms))
    results = {k: [] for k in range(1, 5)}
    forge1 = {k: 0 for k in range(1, 5)}
    forge2 = {k: 0 for k in range(1, 5)}

    for _ in range(TRIALS):
        true_q = random.randrange(L)
        true_p = random.choice(ALL_PATHS)
        surviving = None
        for k in range(1, 5):
            grid, anchors = gen_fn(syms)
            r0, c0 = anchors[true_q]
            resp = eval_path(grid, r0, c0, true_p)
            if k == 1:
                surviving = []
                for q in range(L):
                    ar, ac = anchors[q]
                    pos = {s: [] for s in range(n_syms)}
                    for dr, dc in OFFSETS_NO_ZERO:
                        pos[grid[(ar + dr) % 4][(ac + dc) % 4]].append((dr, dc))
                    p0, p1, p2, p3 = pos[resp[0]], pos[resp[1]], pos[resp[2]], pos[resp[3]]
                    for o0 in p0:
                        for o1 in p1:
                            if o1 == o0:
                                continue
                            for o2 in p2:
                                if o2 == o0 or o2 == o1:
                                    continue
                                for o3 in p3:
                                    if o3 == o0 or o3 == o1 or o3 == o2:
                                        continue
                                    surviving.append((q, (o0, o1, o2, o3)))
            else:
                surviving = [
                    (q, p)
                    for (q, p) in surviving
                    if eval_path(grid, anchors[q][0], anchors[q][1], p) == resp
                ]
            results[k].append(len(surviving))
            f1, f2 = simulate_next_session_forgery(
                surviving, true_q, true_p, gen_fn, syms, forge_rng
            )
            if f1:
                forge1[k] += 1
            if f2:
                forge2[k] += 1

    print(f"Regime: {label} (trials={TRIALS}, seed={SEED}/{SEED+1})")
    for k in range(1, 5):
        vals = sorted(results[k])
        n = len(vals)
        mean = statistics.mean(vals)
        sd = statistics.stdev(vals)
        med = statistics.median(vals)
        p05 = vals[int(0.05 * n)]
        p95 = vals[int(0.95 * n)]
        exact_cnt = sum(1 for v in vals if v == 1)
        exact = exact_cnt / n * 100.0
        ex_lo, ex_hi = wilson_ci_95(exact_cnt, n)
        pr_f1 = forge1[k] / n * 100.0
        f1_lo, f1_hi = wilson_ci_95(forge1[k], n)
        pr_f2 = forge2[k] / n * 100.0
        f2_lo, f2_hi = wilson_ci_95(forge2[k], n)
        print(
            f"  k={k}: mean={mean:6.2f} +/- {sd:6.2f} | median={med:5.1f} | "
            f"P5={p05:3d} | P95={p95:3d} | "
            f"Exact={exact:5.2f}% [{ex_lo:5.2f},{ex_hi:5.2f}] | "
            f"Forge1={pr_f1:5.2f}% [{f1_lo:5.2f},{f1_hi:5.2f}] | "
            f"Forge2={pr_f2:5.2f}% [{f2_lo:5.2f},{f2_hi:5.2f}]"
        )
    print()


def verify_divergence() -> None:
    """Verify Eq. (3) consecutive response divergence probability."""
    random.seed(SEED)
    same_fixed = 0
    same_fresh = 0
    alphabet = list(range(36))
    for _ in range(DIVERGENCE_PAIRS):
        tq = random.randrange(4)
        tp = random.choice(ALL_PATHS)
        g1, a1 = gen_grid_quad([0, 1, 2, 3])
        g2, a2 = gen_grid_quad([0, 1, 2, 3])
        if eval_path(g1, a1[tq][0], a1[tq][1], tp) == eval_path(g2, a2[tq][0], a2[tq][1], tp):
            same_fixed += 1
        s1 = random.sample(alphabet, 4)
        s2 = random.sample(alphabet, 4)
        g1, a1 = gen_grid_quad(s1)
        g2, a2 = gen_grid_quad(s2)
        if eval_path(g1, a1[tq][0], a1[tq][1], tp) == eval_path(g2, a2[tq][0], a2[tq][1], tp):
            same_fresh += 1

    print(f"=== 4. Consecutive Response Divergence (Eq. 3, {DIVERGENCE_PAIRS:,} pairs) ===")
    print(f"Fixed Sigma_sub (worst-case finite grid): {(1 - same_fixed / DIVERGENCE_PAIRS) * 100:.2f}%")
    print(f"Fresh Sigma_sub (|Sigma|=36):             {(1 - same_fresh / DIVERGENCE_PAIRS) * 100:.3f}%")


def verify_two_round_same_secret() -> None:
    """Exact online guessing for two-round mode when one S_u answers two fresh matrices."""
    rng = random.Random(SEED)
    alphabet = list(range(36))
    n_secrets = 4 * len(ALL_PATHS)
    best_probs = []
    for _ in range(TWO_ROUND_PAIRS):
        rounds = []
        for _ in range(2):
            grid, anchors = gen_grid_quad(rng.sample(alphabet, 4), rng)
            rounds.append((grid, anchors))
        joint = collections.Counter()
        for q in range(4):
            (g1, a1), (g2, a2) = rounds
            r1, c1 = a1[q]
            r2, c2 = a2[q]
            for p in ALL_PATHS:
                joint[(eval_path(g1, r1, c1, p), eval_path(g2, r2, c2, p))] += 1
        best_probs.append(max(joint.values()) / n_secrets)

    mean_p = statistics.mean(best_probs)
    print(f"\n=== 6. Two-Round Mode, Same Secret on Two Matrices ({TWO_ROUND_PAIRS} matrix pairs) ===")
    print(f"Best joint guess: mean {mean_p*100:.4f}% (1/{1/mean_p:,.0f}, {-math.log2(mean_p):.2f} bits), "
          f"median 1/{1/statistics.median(best_probs):,.0f}, "
          f"worst case 1/{1/max(best_probs):,.0f} ({-math.log2(max(best_probs)):.2f} bits)")
    print("Each two-round ceremony exposes two (M_t, R_t) pairs, i.e. consumes k += 2.")


def benchmark_server_ops() -> None:
    """Measure pure-Python O(N) matrix synthesis and toroidal evaluation latency."""
    rng = random.Random(SEED)
    alphabet = list(range(36))
    sample_path = ((0, 1), (1, 2), (2, 1), (3, 3))
    t0 = time.perf_counter()
    for _ in range(BENCH_ITERS):
        syms = rng.sample(alphabet, 4)
        grid, anchors = gen_grid_quad(syms, rng)
        ar, ac = anchors[1]
        _ = eval_path(grid, ar, ac, sample_path)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    per_op_us = (elapsed_ms * 1000.0) / BENCH_ITERS
    print(f"\n=== 5. Pure-Python Server Synthesis + Eval Microbenchmark ({BENCH_ITERS:,} ops) ===")
    print(f"Total: {elapsed_ms:.2f} ms | Mean per ceremony: {per_op_us:.2f} us ({per_op_us/1000.0:.4f} ms)")


def main() -> None:
    verify_entropies()
    verify_worked_example()
    print("=== 3. Rational-Adversary Monte Carlo Intersection Analysis (Table III) ===")
    run_mc_regime("Naive (d=1, L=1)", gen_grid_d1, 1, 16)
    run_mc_regime("Half-Balanced (d=2, L=2)", gen_grid_half, 2, 8)
    run_mc_regime("BC-MFA Quadrant-Balanced (d=4, L=4)", gen_grid_quad, 4, 4)
    verify_divergence()
    benchmark_server_ops()
    verify_two_round_same_secret()


if __name__ == "__main__":
    main()
