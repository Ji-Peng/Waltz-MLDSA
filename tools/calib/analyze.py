#!/usr/bin/env python3
"""Analyze per-key ML-DSA rejection-statistics CSV files (stdlib only).

Reads one or more CSV files produced by tools/calib/reject_stats and
reports, per security level (ML-DSA-44/65/87):
  - Pooled rejection rate p = P(rejected | ||c*t0||_inf < gamma2) and its
    99.99% Wilson upper bound (two-sided, matching src/sign.c, plus
    one-sided for reference).
  - Per-key rate summary (mean, observed SD, min, median, p95, max).
  - Method-of-moments between-key variance and SD estimates with a
    nonparametric bootstrap confidence interval over keys.
  - Per-key hint-rejection rates (both additive contribution to p and
    conditional rate given z/r0/ct0 pass), their between-key spread, and
    their Pearson/Spearman correlation with ||t0||_1.
  - Marginal z, r0, ct0, and hint-weight checks as a sanity breakdown.
  - Safety margins relative to the monitor retirement thresholds q in
    {0.7712, 0.8073, 0.7460}.
"""

import argparse
import csv
import math
import random
import sys
from collections import defaultdict

# Retirement thresholds q in src/sign.c (482/625, 8073/10000, 373/500).
P_BAR = {
    44: 0.7712,
    65: 0.8073,
    87: 0.7460,
}

# Normal quantiles for 99.99% Wilson intervals.
Z_9999_TWOSIDED = 3.890591886413094
Z_9999_ONESIDED = 3.7190164854556804


def wilson_ci(k: int, n: int, z: float) -> tuple[float, float]:
    """Return (lo, hi) Wilson score interval for k successes in n trials."""
    if n <= 0:
        return (0.0, 1.0)
    phat = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (phat + z2 / (2.0 * n)) / denom
    half = (z / denom) * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * n)) / n)
    return (max(0.0, center - half), min(1.0, center + half))


def mean(xs: list[float]) -> float:
    return sum(xs) / len(xs)


def sample_var(xs: list[float]) -> float:
    """Unbiased sample variance (ddof = 1)."""
    k = len(xs)
    if k < 2:
        return 0.0
    m = mean(xs)
    return sum((x - m) ** 2 for x in xs) / (k - 1)


def quantile_sorted(sxs: list[float], q: float) -> float:
    """Linear-interpolation quantile on a pre-sorted non-empty list."""
    n = len(sxs)
    if n == 1:
        return sxs[0]
    pos = q * (n - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sxs[lo]
    frac = pos - lo
    return sxs[lo] * (1.0 - frac) + sxs[hi] * frac


def pearson_r(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    if n < 2:
        return float("nan")
    mx = mean(xs)
    my = mean(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    syy = sum((y - my) ** 2 for y in ys)
    if sxx <= 0.0 or syy <= 0.0:
        return float("nan")
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    return sxy / math.sqrt(sxx * syy)


def average_ranks(xs: list[float]) -> list[float]:
    n = len(xs)
    order = sorted(range(n), key=lambda idx: xs[idx])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i + 1
        while j < n and xs[order[j]] == xs[order[i]]:
            j += 1
        avg = 0.5 * (i + j - 1) + 1.0
        for idx in range(i, j):
            ranks[order[idx]] = avg
        i = j
    return ranks


def spearman_rho(xs: list[float], ys: list[float]) -> float:
    return pearson_r(average_ranks(xs), average_ranks(ys))


def mom_variance_component(
    rates: list[float], denom_ns: list[int]
) -> tuple[float, float, float, float]:
    """Method-of-moments between-key variance decomposition.

    Returns (obs_var, mean_bin_var, var_raw, sd_clamped), where
      obs_var      = Var_sample(p_hat_i)
      mean_bin_var = mean(p_hat_i * (1 - p_hat_i) / (n_i - 1))
      var_raw      = obs_var - mean_bin_var
      sd_clamped   = sqrt(max(0.0, var_raw)).

    Using (n_i - 1) makes p_hat_i * (1 - p_hat_i) / (n_i - 1) an exactly
    unbiased estimator of p_i * (1 - p_i) / n_i for every key i.
    """
    obs_var = sample_var(rates)
    bin_vars = [
        (p * (1.0 - p)) / (n - 1) if n > 1 else 0.0
        for p, n in zip(rates, denom_ns)
    ]
    mean_bin_var = mean(bin_vars)
    var_raw = obs_var - mean_bin_var
    sd_clamped = math.sqrt(max(0.0, var_raw))
    return (obs_var, mean_bin_var, var_raw, sd_clamped)


def bootstrap_mom(
    rates: list[float], denom_ns: list[int], n_boot: int, seed: int
) -> dict[str, float]:
    """Nonparametric bootstrap over keys for between-key variance and SD."""
    k = len(rates)
    bin_vars = [
        (p * (1.0 - p)) / (n - 1) if n > 1 else 0.0
        for p, n in zip(rates, denom_ns)
    ]
    rng = random.Random(seed)
    var_samples: list[float] = []
    sd_samples: list[float] = []
    pos_count = 0

    for _ in range(n_boot):
        idxs = [rng.randrange(k) for _ in range(k)]
        s_p = 0.0
        s_p2 = 0.0
        s_bv = 0.0
        for idx in idxs:
            p = rates[idx]
            s_p += p
            s_p2 += p * p
            s_bv += bin_vars[idx]
        obs_v = (s_p2 - (s_p * s_p) / k) / (k - 1) if k > 1 else 0.0
        v_raw = obs_v - (s_bv / k)
        if v_raw > 0.0:
            pos_count += 1
        var_samples.append(v_raw)
        sd_samples.append(math.sqrt(max(0.0, v_raw)))

    var_samples.sort()
    sd_samples.sort()
    return {
        "var_lo95": quantile_sorted(var_samples, 0.025),
        "var_hi95": quantile_sorted(var_samples, 0.975),
        "var_hi99": quantile_sorted(var_samples, 0.99),
        "sd_lo95": quantile_sorted(sd_samples, 0.025),
        "sd_hi95": quantile_sorted(sd_samples, 0.975),
        "sd_hi99": quantile_sorted(sd_samples, 0.99),
        "frac_positive": pos_count / n_boot if n_boot > 0 else 0.0,
    }


def load_rows(paths: list[str]) -> dict[int, list[dict[str, int]]]:
    by_level: dict[int, list[dict[str, int]]] = defaultdict(list)
    for path in paths:
        with open(path, "r", newline="") as f:
            reader = csv.DictReader(f)
            for raw in reader:
                row = {k.strip(): int(v.strip()) for k, v in raw.items()}
                by_level[row["level"]].append(row)
    for lvl in by_level:
        by_level[lvl].sort(key=lambda r: r["key_idx"])
    return dict(sorted(by_level.items()))


def analyze_level(
    level: int, rows: list[dict[str, int]], n_boot: int, seed: int
) -> dict[str, object]:
    n_keys = len(rows)
    total_attempts = sum(r["attempts"] for r in rows)
    total_ct0_fail = sum(r["ct0_fail"] for r in rows)
    total_ct0_ok = sum(r["ct0_ok"] for r in rows)
    total_rej_ct0_ok = sum(r["rejected_given_ct0_ok"] for r in rows)
    total_z_fail = sum(r["z_fail"] for r in rows)
    total_r0_fail = sum(r["r0_fail"] for r in rows)
    total_hint_after_norm = sum(
        r["hint_fail_given_z_r0_ct0_ok"] for r in rows
    )
    total_hint_wt = sum(r["hint_weight_sum"] for r in rows)
    has_hint_fail = "hint_fail" in rows[0]
    total_hint_fail = sum(r["hint_fail"] for r in rows) if has_hint_fail else 0

    total_accepted = total_ct0_ok - total_rej_ct0_ok
    total_z_r0_ct0_ok = total_accepted + total_hint_after_norm

    p_pooled = total_rej_ct0_ok / total_ct0_ok
    w_lo_2s, w_hi_2s = wilson_ci(
        total_rej_ct0_ok, total_ct0_ok, Z_9999_TWOSIDED
    )
    _, w_hi_1s = wilson_ci(total_rej_ct0_ok, total_ct0_ok, Z_9999_ONESIDED)

    ct0_oks = [r["ct0_ok"] for r in rows]
    attempts_list = [r["attempts"] for r in rows]
    t0_l1s = [float(r["t0_l1"]) for r in rows]

    p_keys = [r["rejected_given_ct0_ok"] / r["ct0_ok"] for r in rows]
    p_keys_sorted = sorted(p_keys)
    max_key_pos = max(range(n_keys), key=lambda i: p_keys[i])

    obs_var, mean_bin_var, var_raw, sd_between = mom_variance_component(
        p_keys, ct0_oks
    )
    boot = bootstrap_mom(p_keys, ct0_oks, n_boot, seed + level)

    # Hint-rejection rates:
    # (1) additive contribution to monitored rate p:
    #     hint_fail_given_z_r0_ct0_ok / ct0_ok
    # (2) conditional rate given z, r0, ct0 all pass:
    #     hint_fail_given_z_r0_ct0_ok / (accepted + hint_fail_given_z_r0_ct0_ok)
    hint_r2 = [
        r["hint_fail_given_z_r0_ct0_ok"] / r["ct0_ok"] for r in rows
    ]
    z_r0_ct0_oks = [
        (r["ct0_ok"] - r["rejected_given_ct0_ok"])
        + r["hint_fail_given_z_r0_ct0_ok"]
        for r in rows
    ]
    hint_cond = [
        r["hint_fail_given_z_r0_ct0_ok"] / denom
        for r, denom in zip(rows, z_r0_ct0_oks)
    ]
    hint_wt_mean_keys = [
        r["hint_weight_sum"] / r["attempts"] for r in rows
    ]
    hint_marg = (
        [r["hint_fail"] / r["attempts"] for r in rows] if has_hint_fail else []
    )

    _, _, hint_r2_var_raw, hint_r2_sd_between = mom_variance_component(
        hint_r2, ct0_oks
    )
    hint_r2_boot = bootstrap_mom(
        hint_r2, ct0_oks, n_boot, seed + 1000 + level
    )
    _, _, hint_cond_var_raw, hint_cond_sd_between = mom_variance_component(
        hint_cond, z_r0_ct0_oks
    )

    # Norm-only (z or r0) and marginal z, r0 decomposition as sanity checks.
    norm_r2 = [
        (r["rejected_given_ct0_ok"] - r["hint_fail_given_z_r0_ct0_ok"])
        / r["ct0_ok"]
        for r in rows
    ]
    z_rates = [r["z_fail"] / r["attempts"] for r in rows]
    r0_rates = [r["r0_fail"] / r["attempts"] for r in rows]

    _, _, norm_var_raw, norm_sd_between = mom_variance_component(
        norm_r2, ct0_oks
    )
    _, _, z_var_raw, z_sd_between = mom_variance_component(
        z_rates, attempts_list
    )
    _, _, r0_var_raw, r0_sd_between = mom_variance_component(
        r0_rates, attempts_list
    )

    p_bar = P_BAR[level]
    margin_wilson_2s = p_bar - w_hi_2s
    margin_wilson_1s = p_bar - w_hi_1s
    margin_4sigma = p_bar - (p_pooled + 4.0 * sd_between)
    margin_4sigma_ub95 = p_bar - (w_hi_2s + 4.0 * boot["sd_hi95"])
    margin_max_key = p_bar - p_keys[max_key_pos]
    sigmas_to_pbar = (
        (p_bar - p_pooled) / sd_between if sd_between > 0.0 else float("inf")
    )

    return {
        "level": level,
        "p_bar": p_bar,
        "n_keys": n_keys,
        "attempts_per_key_min": min(attempts_list),
        "attempts_per_key_max": max(attempts_list),
        "total_attempts": total_attempts,
        "total_ct0_fail": total_ct0_fail,
        "total_ct0_ok": total_ct0_ok,
        "total_rej_ct0_ok": total_rej_ct0_ok,
        "total_accepted": total_accepted,
        "total_z_fail": total_z_fail,
        "total_r0_fail": total_r0_fail,
        "total_hint_after_norm": total_hint_after_norm,
        "total_z_r0_ct0_ok": total_z_r0_ct0_ok,
        "total_hint_wt": total_hint_wt,
        "has_hint_fail": has_hint_fail,
        "total_hint_fail": total_hint_fail,
        "p_pooled": p_pooled,
        "wilson_lo_9999_2s": w_lo_2s,
        "wilson_hi_9999_2s": w_hi_2s,
        "wilson_hi_9999_1s": w_hi_1s,
        "p_key_mean": mean(p_keys),
        "p_key_obs_sd": math.sqrt(obs_var),
        "p_key_min": p_keys_sorted[0],
        "p_key_median": quantile_sorted(p_keys_sorted, 0.5),
        "p_key_p95": quantile_sorted(p_keys_sorted, 0.95),
        "p_key_max": p_keys_sorted[-1],
        "max_key_idx": rows[max_key_pos]["key_idx"],
        "max_key_t0_l1": rows[max_key_pos]["t0_l1"],
        "max_key_hint_r2": hint_r2[max_key_pos],
        "obs_var": obs_var,
        "mean_bin_var": mean_bin_var,
        "between_var_raw": var_raw,
        "between_var_clamped": max(0.0, var_raw),
        "between_sd": sd_between,
        "boot": boot,
        "hint_r2_pooled": total_hint_after_norm / total_ct0_ok,
        "hint_r2_mean": mean(hint_r2),
        "hint_r2_obs_sd": math.sqrt(sample_var(hint_r2)),
        "hint_r2_min": min(hint_r2),
        "hint_r2_max": max(hint_r2),
        "hint_r2_between_var_raw": hint_r2_var_raw,
        "hint_r2_between_sd": hint_r2_sd_between,
        "hint_r2_boot": hint_r2_boot,
        "hint_r2_corr_t0_pearson": pearson_r(hint_r2, t0_l1s),
        "hint_r2_corr_t0_spearman": spearman_rho(hint_r2, t0_l1s),
        "hint_cond_pooled": total_hint_after_norm / total_z_r0_ct0_ok,
        "hint_cond_mean": mean(hint_cond),
        "hint_cond_obs_sd": math.sqrt(sample_var(hint_cond)),
        "hint_cond_min": min(hint_cond),
        "hint_cond_max": max(hint_cond),
        "hint_cond_between_var_raw": hint_cond_var_raw,
        "hint_cond_between_sd": hint_cond_sd_between,
        "hint_cond_corr_t0_pearson": pearson_r(hint_cond, t0_l1s),
        "hint_cond_corr_t0_spearman": spearman_rho(hint_cond, t0_l1s),
        "hint_marg_pooled": (
            total_hint_fail / total_attempts if has_hint_fail else float("nan")
        ),
        "hint_marg_corr_t0_pearson": (
            pearson_r(hint_marg, t0_l1s) if has_hint_fail else float("nan")
        ),
        "hint_wt_mean": total_hint_wt / total_attempts,
        "hint_wt_corr_t0_pearson": pearson_r(hint_wt_mean_keys, t0_l1s),
        "p_key_corr_t0_pearson": pearson_r(p_keys, t0_l1s),
        "p_key_corr_t0_spearman": spearman_rho(p_keys, t0_l1s),
        "t0_l1_mean": mean(t0_l1s),
        "t0_l1_sd": math.sqrt(sample_var(t0_l1s)),
        "t0_l1_min": min(t0_l1s),
        "t0_l1_max": max(t0_l1s),
        "norm_between_var_raw": norm_var_raw,
        "norm_between_sd": norm_sd_between,
        "z_pooled": total_z_fail / total_attempts,
        "z_between_var_raw": z_var_raw,
        "z_between_sd": z_sd_between,
        "r0_pooled": total_r0_fail / total_attempts,
        "r0_between_var_raw": r0_var_raw,
        "r0_between_sd": r0_sd_between,
        "margin_wilson_2s": margin_wilson_2s,
        "margin_wilson_1s": margin_wilson_1s,
        "margin_4sigma": margin_4sigma,
        "margin_4sigma_ub95": margin_4sigma_ub95,
        "margin_max_key": margin_max_key,
        "sigmas_to_pbar": sigmas_to_pbar,
    }


def print_text_report(results: list[dict[str, object]], n_boot: int) -> None:
    for r in results:
        b = r["boot"]
        hb = r["hint_r2_boot"]
        print(
            f"=== ML-DSA-{r['level']} "
            f"(K={r['n_keys']} keys, M={r['attempts_per_key_min']}..{r['attempts_per_key_max']}, "
            f"N_total={r['total_attempts']:,}, ct0_fail={r['total_ct0_fail']}) ==="
        )
        print(
            f"  Pooled p = P(rej | ct0_ok): {r['p_pooled']:.6f} "
            f"({r['total_rej_ct0_ok']:,} / {r['total_ct0_ok']:,})"
        )
        print(
            f"  99.99% Wilson CI (2-sided, z={Z_9999_TWOSIDED:.4f}): "
            f"[{r['wilson_lo_9999_2s']:.6f}, {r['wilson_hi_9999_2s']:.6f}]"
            f"  (1-sided UB: {r['wilson_hi_9999_1s']:.6f})"
        )
        print(
            f"  Per-key p_i: mean={r['p_key_mean']:.6f}, "
            f"obs_sd={r['p_key_obs_sd']:.6f}, "
            f"min={r['p_key_min']:.6f}, median={r['p_key_median']:.6f}, "
            f"p95={r['p_key_p95']:.6f}, max={r['p_key_max']:.6f} "
            f"(key_idx={r['max_key_idx']}, ||t0||_1={r['max_key_t0_l1']:,}, "
            f"hint_r2={r['max_key_hint_r2']:.6f})"
        )
        print(
            f"  Between-key variance (MoM, B={n_boot} key bootstrap):"
        )
        print(
            f"    obs_var      = {r['obs_var']:.6e}, "
            f"mean_bin_var = {r['mean_bin_var']:.6e}"
        )
        print(
            f"    var_between  = {r['between_var_raw']:+.6e} "
            f"(clamped {r['between_var_clamped']:.6e}), "
            f"95% boot CI [{b['var_lo95']:+.6e}, {b['var_hi95']:+.6e}], "
            f"P(var>0)={b['frac_positive']:.3f}"
        )
        print(
            f"    sd_between   = {r['between_sd']:.6f}, "
            f"95% boot CI [{b['sd_lo95']:.6f}, {b['sd_hi95']:.6f}], "
            f"99% boot UB {b['sd_hi99']:.6f}"
        )
        print(
            f"  Hint rejection (additive, hint_fail_after_norm / ct0_ok):"
        )
        print(
            f"    pooled={r['hint_r2_pooled']:.6f}, "
            f"mean={r['hint_r2_mean']:.6f}, obs_sd={r['hint_r2_obs_sd']:.6f}, "
            f"min={r['hint_r2_min']:.6f}, max={r['hint_r2_max']:.6f}"
        )
        print(
            f"    between_sd={r['hint_r2_between_sd']:.6f} "
            f"(95% boot CI [{hb['sd_lo95']:.6f}, {hb['sd_hi95']:.6f}]), "
            f"corr(||t0||_1): Pearson r={r['hint_r2_corr_t0_pearson']:+.4f}, "
            f"Spearman rho={r['hint_r2_corr_t0_spearman']:+.4f}"
        )
        print(
            f"  Hint rejection (conditional, hint_fail_after_norm / z_r0_ct0_ok):"
        )
        print(
            f"    pooled={r['hint_cond_pooled']:.6f}, "
            f"mean={r['hint_cond_mean']:.6f}, obs_sd={r['hint_cond_obs_sd']:.6f}, "
            f"min={r['hint_cond_min']:.6f}, max={r['hint_cond_max']:.6f}, "
            f"between_sd={r['hint_cond_between_sd']:.6f}"
        )
        print(
            f"    corr(||t0||_1): Pearson r={r['hint_cond_corr_t0_pearson']:+.4f}, "
            f"Spearman rho={r['hint_cond_corr_t0_spearman']:+.4f}"
        )
        print(
            f"  Other correlations with ||t0||_1 "
            f"(mean={r['t0_l1_mean']:.1f}, sd={r['t0_l1_sd']:.1f}):"
        )
        print(
            f"    mean_hint_wt={r['hint_wt_mean']:.3f} (r={r['hint_wt_corr_t0_pearson']:+.4f}), "
            f"p_i (r={r['p_key_corr_t0_pearson']:+.4f}, rho={r['p_key_corr_t0_spearman']:+.4f})"
            + (
                f", marginal_hint={r['hint_marg_pooled']:.6f} "
                f"(r={r['hint_marg_corr_t0_pearson']:+.4f})"
                if r["has_hint_fail"]
                else ""
            )
        )
        print(
            f"  Sanity breakdown (MoM between-key var / sd):"
        )
        print(
            f"    z_fail    : pooled={r['z_pooled']:.6f}, "
            f"var_raw={r['z_between_var_raw']:+.3e}, sd={r['z_between_sd']:.6f}"
        )
        print(
            f"    r0_fail   : pooled={r['r0_pooled']:.6f}, "
            f"var_raw={r['r0_between_var_raw']:+.3e}, sd={r['r0_between_sd']:.6f}"
        )
        print(
            f"    norm|ct0ok: var_raw={r['norm_between_var_raw']:+.3e}, "
            f"sd={r['norm_between_sd']:.6f}"
        )
        print(f"  Margins vs p_bar = {r['p_bar']:.3f}:")
        print(
            f"    p_bar - Wilson99.99%_UB (2-sided) = {r['margin_wilson_2s']:+.6f}"
            f"  (1-sided: {r['margin_wilson_1s']:+.6f})"
        )
        print(
            f"    p_bar - (pooled + 4*sd_between)   = {r['margin_4sigma']:+.6f}"
            f"  ({r['sigmas_to_pbar']:.1f} between-key SDs)"
        )
        print(
            f"    p_bar - (W_UB + 4*sd_boot_hi95)   = {r['margin_4sigma_ub95']:+.6f}"
        )
        print(
            f"    p_bar - max_per_key_rate          = {r['margin_max_key']:+.6f}"
        )
        print()


def print_markdown_tables(results: list[dict[str, object]]) -> None:
    print("### Summary Table: Monitored Rejection Rate and Margins")
    print()
    print(
        "| Level | $\\bar{p}$ | Pooled $p$ | 99.99% Wilson UB | Max key $p_i$ "
        "| Obs SD | Between-key SD (95% CI) | $\\bar{p} - \\text{Wilson UB}$ "
        "| $\\bar{p} - (p + 4\\sigma_{\\text{key}})$ |"
    )
    print(
        "|---|---:|---:|---:|---:|---:|---|---:|---:|"
    )
    for r in results:
        b = r["boot"]
        print(
            f"| ML-DSA-{r['level']} | {r['p_bar']:.3f} | {r['p_pooled']:.6f} "
            f"| {r['wilson_hi_9999_2s']:.6f} | {r['p_key_max']:.6f} "
            f"| {r['p_key_obs_sd']:.6f} "
            f"| {r['between_sd']:.6f} [{b['sd_lo95']:.6f}, {b['sd_hi95']:.6f}] "
            f"| {r['margin_wilson_2s']:+.6f} | {r['margin_4sigma']:+.6f} |"
        )
    print()
    print("### Per-Key Hint-Rejection Rates and Correlation with $\\|t_0\\|_1$")
    print()
    print(
        "| Level | Hint / `ct0_ok` mean | SD (obs / key) | Min | Max "
        "| $r(\\|t_0\\|_1)$ | Hint / norm-ok mean | Min | Max | $r(\\|t_0\\|_1)$ |"
    )
    print(
        "|---|---:|---|---:|---:|---:|---:|---:|---:|---:|"
    )
    for r in results:
        print(
            f"| ML-DSA-{r['level']} | {r['hint_r2_mean']:.6f} "
            f"| {r['hint_r2_obs_sd']:.6f} / {r['hint_r2_between_sd']:.6f} "
            f"| {r['hint_r2_min']:.6f} | {r['hint_r2_max']:.6f} "
            f"| {r['hint_r2_corr_t0_pearson']:+.4f} "
            f"| {r['hint_cond_mean']:.6f} "
            f"| {r['hint_cond_min']:.6f} | {r['hint_cond_max']:.6f} "
            f"| {r['hint_cond_corr_t0_pearson']:+.4f} |"
        )


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        description="Analyze per-key ML-DSA rejection-statistics CSV files."
    )
    ap.add_argument("csv_files", nargs="+", help="Input CSV file(s)")
    ap.add_argument(
        "-b",
        "--bootstrap",
        type=int,
        default=10000,
        help="Bootstrap resamples over keys (default: 10000)",
    )
    ap.add_argument(
        "-s",
        "--seed",
        type=int,
        default=2026,
        help="Bootstrap RNG seed (default: 2026)",
    )
    ap.add_argument(
        "--markdown",
        action="store_true",
        help="Also emit Markdown summary tables",
    )
    args = ap.parse_args(argv)

    by_level = load_rows(args.csv_files)
    if not by_level:
        print("error: no rows found", file=sys.stderr)
        return 1

    results = [
        analyze_level(lvl, rows, args.bootstrap, args.seed)
        for lvl, rows in by_level.items()
    ]
    print_text_report(results, args.bootstrap)
    if args.markdown:
        print_markdown_tables(results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
