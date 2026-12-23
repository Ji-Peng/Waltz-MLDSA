#!/usr/bin/env python3
"""Aggregate benchmark CSVs into standalone LaTeX tables, figure data, and paper-results.tex.

Uses Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import csv
import importlib.util
import os
import statistics
import sys
from typing import Any


_TRIPTYCH_COST_MODEL: Any = None


def _load_triptych_cost_model() -> Any:
    """Import baselines/triptych/cost_model.py by path (cached)."""
    global _TRIPTYCH_COST_MODEL
    if _TRIPTYCH_COST_MODEL is not None:
        return _TRIPTYCH_COST_MODEL
    cm_path = os.path.normpath(
        os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "..",
            "baselines",
            "triptych",
            "cost_model.py",
        )
    )
    if not os.path.isfile(cm_path):
        return None
    spec = importlib.util.spec_from_file_location("tpc_triptych_cost_model", cm_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    _TRIPTYCH_COST_MODEL = mod
    return mod


def _resolve_break_even_edabit_bytes(
    lv: int,
    s: int,
    off_map: dict[tuple[int, int], dict[str, str]],
    trip_map: dict[tuple[int, int, str, str], dict[str, str]],
) -> float | None:
    """Return break-even edaBit price (B/edaBit) at 0.2 b/COT against priced offline bytes.

    Reads the break_even_edabit_bytes column from triptych_model.csv when present,
    falling back to baselines/triptych/cost_model.py when the column is absent.
    """
    tr = trip_map.get((lv, s, "allin", "model")) or trip_map.get((lv, s, "reported", "model"))
    if tr:
        raw_be = (tr.get("break_even_edabit_bytes") or "").strip()
        if raw_be:
            return float(raw_be)

    off_row = off_map.get((lv, s))
    if not off_row:
        return None
    priced_b = float(off_row.get("priced_bytes") or 0.0)
    if priced_b <= 0.0:
        return None

    cm = _load_triptych_cost_model()
    if cm is None:
        return None
    cot_bits = (
        float(tr["cot_bits"])
        if (tr and (tr.get("cot_bits") or "").strip())
        else cm.DEFAULT_COT_BITS
    )
    return float(cm.break_even_edabit_bytes(lv, s, priced_b / 1e6, cot_bits=cot_bits))


EXACT_ONLINE_PAYLOAD = {
    44: (800, 2336, 2960, 6096),
    65: (800, 3552, 3696, 8048),
    87: (1056, 4352, 5168, 10576),
}

PROFILE_RTT_MS = {
    "lan": 0.0,
    "wan50": 50.0,
    "mobile": 100.0,
}

PROFILE_LABELS = {
    "lan": "LAN",
    "wan50": "WAN-50",
    "mobile": "Mobile",
}

DEFAULT_PAR_K = {44: 4, 65: 5, 87: 4}

TRIPTYCH_EXPECTED_ATTEMPTS = {44: 4.25, 65: 5.10, 87: 3.85}

LEVEL_TAGS = (
    (44, "FF"),
    (65, "SF"),
    (87, "ES"),
)

WORKER_TAGS = (
    (1, "One"),
    (2, "Two"),
    (4, "Four"),
    (8, "Eight"),
)


def read_csv_rows(path: str) -> list[dict[str, str]]:
    if not os.path.isfile(path):
        return []
    with open(path, newline="", encoding="utf-8") as fp:
        return list(csv.DictReader(fp))


def tex_escape(s: str) -> str:
    return (
        s.replace("\\", "\\textbackslash{}")
        .replace("_", "\\_")
        .replace("%", "\\%")
        .replace("&", "\\&")
        .replace("#", "\\#")
    )


def fmt_int(val: float | int | None) -> str:
    if val is None:
        return "n.r."
    return f"{round(float(val)):,}"


def fmt_f(val: float | None, digits: int = 2, comma: bool = False) -> str:
    if val is None:
        return "n.r."
    if comma:
        return f"{float(val):,.{digits}f}"
    return f"{float(val):.{digits}f}"


def fmt_math_int(val: int) -> str:
    return f"{val:,}".replace(",", "{,}")


def detect_arch_label(results_dir: str) -> str:
    env_path = os.path.join(results_dir, "env.txt")
    if not os.path.isfile(env_path):
        return ""
    with open(env_path, encoding="utf-8") as fp:
        for line in fp:
            if line.startswith("Architecture:"):
                arch = line.split(":", 1)[1].strip().lower()
                if arch in ("x86_64", "amd64", "x86"):
                    return "x86"
                if arch in ("aarch64", "arm64") or arch.startswith("arm"):
                    return "ARM"
                return arch
    return ""


def index_offline(rows: list[dict[str, str]]) -> dict[tuple[int, int], dict[str, str]]:
    out: dict[tuple[int, int], dict[str, str]] = {}
    for r in rows:
        out[(int(r["level"]), int(r["s"]))] = r
    return out


def index_triptych(
    rows: list[dict[str, str]],
) -> dict[tuple[int, int, str, str], dict[str, str]]:
    out: dict[tuple[int, int, str, str], dict[str, str]] = {}
    for r in rows:
        key = (int(r["level"]), int(r["s"]), r["scope"], r["cot_mode"])
        out[key] = r
    return out


def index_fips(rows: list[dict[str, str]]) -> dict[int, dict[str, str]]:
    out: dict[int, dict[str, str]] = {}
    for r in rows:
        out[int(r["level"])] = r
    return out


def index_summary_by_key(
    rows: list[dict[str, str]],
) -> dict[tuple[int, str, int, str], dict[str, str]]:
    out: dict[tuple[int, str, int, str], dict[str, str]] = {}
    for r in rows:
        if r.get("kind") != "tpc":
            continue
        key = (int(r["level"]), r["profile"], int(r["K"]), r["offline_mode"])
        out[key] = r
    return out


def build_tab1_comparison(
    off_map: dict[tuple[int, int], dict[str, str]],
    trip_map: dict[tuple[int, int, str, str], dict[str, str]],
    quoted_rows: list[dict[str, str]],
) -> str:
    def off_mb(lv: int, s: int, col: str) -> str:
        r = off_map.get((lv, s))
        if not r:
            return "n.r."
        return f"{float(r[col]) / 1e6:.2f}"

    def trip_mb(lv: int, s: int, scope: str, cot_mode: str) -> str:
        r = trip_map.get((lv, s, scope, cot_mode))
        if not r:
            return "n.r."
        return f"{float(r['offline_total_mb']):.2f}"

    meas_cot_str = None
    for k, r in trip_map.items():
        if k[3] == "measured":
            meas_cot_str = f"{float(r['cot_bits']):.3f}"
            break

    t_p2_44 = None
    if (44, 40, "reported", "model") in trip_map:
        t_p2_44 = int(trip_map[(44, 40, "reported", "model")]["online_p2_bytes"])

    quoted_by_scheme: dict[str, dict[str, str]] = {}
    for qr in quoted_rows:
        if int(qr["level"]) == 44:
            quoted_by_scheme[qr["scheme"]] = qr

    rows_tex: list[str] = []
    # Measured row (this work)
    our_onl_44 = EXACT_ONLINE_PAYLOAD[44][3]
    rows_tex.append(
        f"    \\textbf{{This work (meas.)}} & meas. & 3 & {our_onl_44:,} & "
        f"{off_mb(44, 40, 'total_bytes')} & {off_mb(44, 64, 'total_bytes')} & "
        f"Yes & UC mal. & No \\\\"
    )
    rows_tex.append(
        f"    This work (0.2 b/COT) & priced & 3 & {our_onl_44:,} & "
        f"{off_mb(44, 40, 'priced_bytes')} & {off_mb(44, 64, 'priced_bytes')} & "
        f"Yes & UC mal. & No \\\\"
    )

    # Triptych rows (recomputed at model 0.2 b/COT and measured COT if available)
    t_onl_str = f"{t_p2_44:,}" if t_p2_44 is not None else "n.r."
    rows_tex.append(
        f"    Triptych (excl., 0.2) & recomp. & 4 & {t_onl_str} & "
        f"{trip_mb(44, 40, 'reported', 'model')} & {trip_mb(44, 64, 'reported', 'model')} & "
        f"No & Mal. & No* \\\\"
    )
    rows_tex.append(
        f"    Triptych (all-in, 0.2) & recomp. & 4 & {t_onl_str} & "
        f"{trip_mb(44, 40, 'allin', 'model')} & {trip_mb(44, 64, 'allin', 'model')} & "
        f"No & Mal. & No* \\\\"
    )
    if meas_cot_str is not None:
        rows_tex.append(
            f"    Triptych (excl., {meas_cot_str}) & recomp. & 4 & {t_onl_str} & "
            f"{trip_mb(44, 40, 'reported', 'measured')} & {trip_mb(44, 64, 'reported', 'measured')} & "
            f"No & Mal. & No* \\\\"
        )
        rows_tex.append(
            f"    Triptych (all-in, {meas_cot_str}) & recomp. & 4 & {t_onl_str} & "
            f"{trip_mb(44, 40, 'allin', 'measured')} & {trip_mb(44, 64, 'allin', 'measured')} & "
            f"No & Mal. & No* \\\\"
        )

    short_law = {
        "Yes (orig.)": "Yes*",
        "No (hyperball)": "No (ball)",
        "No (discrete Gaussian)": "No (Gauss.)",
    }
    short_sec = {
        "UC malicious (1-of-2)": "UC mal.",
        "Game TS-UF-0": "TS-UF-0",
    }
    short_hlp = {
        "Trusted CRP": "CRP",
        "No": "No",
    }

    # Quoted rows (greyed text to clearly distinguish quoted literature values)
    for name in ("Trilithium", "Mithril", "Pebble"):
        qr = quoted_by_scheme.get(name)
        if not qr:
            continue
        onl_b = int(qr["online_bytes_per_party_att"])
        off40 = qr["offline_mb_per_att_s40"] or "--"
        off64 = qr["offline_mb_per_att_s64"] or "--"
        if off40 == "0.00001":
            off40 = "$\\approx 0$"
        law = short_law.get(qr["exact_fips_law"], qr["exact_fips_law"])
        sec = short_sec.get(qr["security_model"], qr["security_model"])
        hlp = short_hlp.get(qr["helper_required"], qr["helper_required"])
        rds = qr["online_rounds"].replace(" (+1 off.)", "+1")
        rows_tex.append(
            f"    \\textcolor{{black!65}}{{{name}}} & \\textcolor{{black!65}}{{quoted}} & "
            f"\\textcolor{{black!65}}{{{tex_escape(rds)}}} & "
            f"\\textcolor{{black!65}}{{{onl_b:,}}} & "
            f"\\textcolor{{black!65}}{{{off40}}} & "
            f"\\textcolor{{black!65}}{{{off64}}} & "
            f"\\textcolor{{black!65}}{{{tex_escape(law)}}} & "
            f"\\textcolor{{black!65}}{{{tex_escape(sec)}}} & "
            f"\\textcolor{{black!65}}{{{tex_escape(hlp)}}} \\\\"
        )

    body = "\n".join(rows_tex)
    return f"""\\begin{{table*}}[t]
  \\centering
  \\begin{{talltblr}}[
    caption = {{Comparison of two-party ML-DSA-44 signing protocols ($n = 2$).}},
    label = {{tab:comparison-eval}},
    remark{{Note}} = {{Online bytes show the larger sender per attempt; offline sizes are decimal MB summed over both parties. Triptych is recomputed from its formulas (excl.\\ omits edaBits; all-in charges 1,160 B/edaBit; *dealer benchmark). Grey rows are quoted from prior papers.}},
  ]{{
    width = \\linewidth,
    colspec = {{X[2.1,l] X[0.9,l] X[0.6,r] X[1.0,r] X[0.8,r] X[0.8,r] X[1.0,l] X[0.9,l] X[0.7,l]}},
    colsep = 3pt,
    row{{1}} = {{font=\\bfseries}},
    rows = {{valign=m}},
    hline{{1,2,Z}} = {{1pt}},
  }}
    Protocol & Source & Rds & Onl.\\ B/pty & Off.\\ 40 & Off.\\ 64 & Law & Sec. & Helper \\\\
{body}
  \\end{{talltblr}}
\\end{{table*}}
"""


def build_tab2_online_offline(
    onl_map: dict[tuple[int, str, int, str], dict[str, str]],
    e2e_map: dict[tuple[int, str, int, str], dict[str, str]],
    off_map: dict[tuple[int, int], dict[str, str]],
    trip_map: dict[tuple[int, int, str, str], dict[str, str]],
) -> str:
    # Part A: Online bytes per level
    onl_lines: list[str] = []
    for lv in (44, 65, 87):
        r1, r2, r3, tot = EXACT_ONLINE_PAYLOAD[lv]
        # Prefer measured K=1 online_bytes.csv, fallback to e2e
        rec = onl_map.get((lv, "lan", 1, "dealer")) or e2e_map.get((lv, "lan", DEFAULT_PAR_K[lv], "real"))
        sig_b = fmt_int(float(rec["online_bytes_per_sig_mean"])) if rec else "n.r."
        t_rec = trip_map.get((lv, 40, "reported", "model")) or trip_map.get(
            (lv, 64, "reported", "model")
        )
        t_p2 = int(t_rec["online_p2_bytes"]) if t_rec else None
        t_tot = (
            int(t_rec["online_total_bytes"])
            if (t_rec and t_rec.get("online_total_bytes"))
            else (
                int(t_rec["online_p1_bytes"]) + int(t_rec["online_p2_bytes"])
                if t_rec
                else None
            )
        )
        p2_ratio = f"{t_p2 / tot:.1f}$\\times$" if t_p2 else "n.r."
        tot_ratio = f"{t_tot / (2 * tot):.1f}$\\times$" if t_tot else "n.r."
        t_p2_str = f"{t_p2:,}" if t_p2 is not None else "n.r."
        t_tot_str = f"{t_tot:,}" if t_tot is not None else "n.r."
        onl_lines.append(
            f"    ML-DSA-{lv} & {r1:,} & {r2:,} & {r3:,} & {tot:,} & {sig_b} & "
            f"{t_p2_str} & {p2_ratio} & {t_tot_str} & {tot_ratio} \\\\"
        )

    # Part B: Offline communication breakdown (decimal MB per attempt)
    off_lines: list[str] = []
    has_meas_cot = any(k[3] == "measured" for k in trip_map)
    meas_cot_str = None
    for k, tr in trip_map.items():
        if k[3] == "measured":
            meas_cot_str = f"{float(tr['cot_bits']):.3f}"
            break
    if meas_cot_str is None and (44, 64) in off_map:
        meas_cot_str = f"{float(off_map[(44, 64)]['cot_bits']):.3f}"

    for s in (64, 40):
        for lv in (44, 65, 87):
            r = off_map.get((lv, s))
            tr_m = trip_map.get((lv, s, "allin", "model"))
            tr_c = trip_map.get((lv, s, "allin", "measured")) if has_meas_cot else None
            tr_rep_m = trip_map.get((lv, s, "reported", "model"))

            if r:
                tri = f"{float(r['triples_bytes']) / 1e6:.2f}"
                gmw = f"{float(r['gmw_bytes']) / 1e6:.2f}"
                tab = f"{float(r['tables_bytes']) / 1e6:.2f}"
                com = f"{float(r['commits_bytes']) / 1e6:.2f}"
                meas = f"{float(r['total_bytes']) / 1e6:.2f}"
                pric = f"{float(r['priced_bytes']) / 1e6:.2f}"
            else:
                tri = gmw = tab = com = meas = pric = "n.r."

            t_rep = f"{float(tr_rep_m['offline_total_mb']):.2f}" if tr_rep_m else "n.r."
            t_all_m = f"{float(tr_m['offline_total_mb']):.2f}" if tr_m else "n.r."
            t_all_c = f"{float(tr_c['offline_total_mb']):.2f}" if tr_c else "n.r."

            off_lines.append(
                f"    ML-DSA-{lv} & {s} & {tri} & {gmw} & {tab} & {com} & "
                f"\\textbf{{{meas}}} & {pric} & {t_rep} & {t_all_m} & {t_all_c} \\\\"
            )

    meas_cot_note = f" (${meas_cot_str}$)" if meas_cot_str is not None else ""
    onl_body = "\n".join(onl_lines)
    off_body = "\n".join(off_lines)
    return f"""\\begin{{table*}}[t]
  \\centering
  \\begin{{talltblr}}[
    caption = {{Online per-party payload bytes per attempt (3 rounds) versus Triptych.}},
    label = {{tab:online}},
    remark{{Note}} = {{R1--R3 and Tot./att are exact per-party payloads (framing adds 37 B/round and 4 B/att). 2-pty/sig is mean framed two-party traffic ($K=1$). T.\\ P2 and T.\\ tot.\\ are Triptych's larger sender and two-party total per attempt (4 rounds, recomputed), with ratios against our per-party and two-party totals.}},
  ]{{
    width = \\linewidth,
    colspec = {{X[1.35,l] X[0.85,r] X[0.85,r] X[0.85,r] X[1.0,r] X[1.15,r] X[1.05,r] X[0.95,r] X[1.05,r] X[1.05,r]}},
    colsep = 3pt,
    row{{1}} = {{font=\\bfseries}},
    rows = {{valign=m}},
    hline{{1,2,Z}} = {{1pt}},
  }}
    Level & R1 (B) & R2 (B) & R3 (B) & Tot./att & 2-pty/sig & T.\\ P2 & P2 rat. & T.\\ tot. & Tot.\\ rat. \\\\
{onl_body}
  \\end{{talltblr}}
\\end{{table*}}

\\begin{{table*}}[t]
  \\centering
  \\begin{{talltblr}}[
    caption = {{Offline communication per attempt (both parties, decimal MB) versus Triptych.}},
    label = {{tab:offline}},
    remark{{Note}} = {{Traffic splits into triples, GMW+flags, table gates, and commitments+$\\Pi_{{\\mathsf{{Dual}}}}$ (Meas.); Priced uses $0.2$ b/COT. Triptych: Rep.\\ excludes edaBits ($0.2$ b/COT); All adds edaBits at $0.2$ or measured{meas_cot_note} b/COT.}},
  ]{{
    width = \\linewidth,
    colspec = {{X[1.45,l] X[0.45,r] X[0.8,r] X[0.75,r] X[0.75,r] X[0.75,r] X[0.85,r] X[0.9,r] X[0.95,r] X[1.2,r] X[1.2,r]}},
    colsep = 3pt,
    row{{1}} = {{font=\\bfseries}},
    rows = {{valign=m}},
    hline{{1,2,Z}} = {{1pt}},
  }}
    Level & $s$ & Trip. & GMW & Tab. & Com. & Meas. & Priced & T.\\ Rep. & T.\\ All (0.2) & T.\\ All (m.) \\\\
{off_body}
  \\end{{talltblr}}
\\end{{table*}}
"""


def storage_by_level(
    off_map: dict[tuple[int, int], dict[str, str]], real_dir: str | None
) -> dict[int, int]:
    """Per-party stored bytes per attempt, by level.

    The value is a deterministic function of the parameter set. It is read from
    offline.csv; result sets produced before the column existed fall back to the
    offline CSVs of the real-deployment runs.
    """
    out: dict[int, int] = {}
    for (lv, s_val), r in off_map.items():
        v = (r.get("storage_bytes_per_att_party") or "").strip()
        if v and s_val == 64:
            out[lv] = int(float(v))
    if real_dir and len(out) < 3:
        for root, _dirs, files in sorted(os.walk(real_dir)):
            for fn in sorted(files):
                if not (fn.startswith(("off_L", "emu_off_L")) and fn.endswith(".csv")):
                    continue
                for r in read_csv_rows(os.path.join(root, fn)):
                    v = (r.get("storage_bytes_per_att_party") or "").strip()
                    lv = int(r.get("level", "0") or 0)
                    if v and lv in (44, 65, 87) and lv not in out:
                        out[lv] = int(float(v))
    return out


def build_tab3_cpu(
    fips_map: dict[int, dict[str, str]],
    onl_map: dict[tuple[int, str, int, str], dict[str, str]],
    e2e_map: dict[tuple[int, str, int, str], dict[str, str]],
    off_map: dict[tuple[int, int], dict[str, str]],
    thr_rows: list[dict[str, str]],
    arch_label: str = "",
    storage: dict[int, int] | None = None,
) -> tuple[str, str]:
    """Return the CPU table and the multi-worker scaling table as separate floats."""
    cpu_lines: list[str] = []
    for lv in (44, 65, 87):
        fr = fips_map.get(lv)
        f_sign = fmt_f(float(fr["sign_ms_median"]), 3) if fr else "n.r."
        f_ver = fmt_f(float(fr["verify_ms_median"]), 3) if fr else "n.r."

        or1 = onl_map.get((lv, "lan", 1, "dealer"))
        orp = onl_map.get((lv, "lan", DEFAULT_PAR_K[lv], "dealer"))
        er = e2e_map.get((lv, "lan", DEFAULT_PAR_K[lv], "real"))
        ofr = off_map.get((lv, 64))

        lan_k1 = fmt_f(float(or1["online_ms_median"]), 2) if or1 else "n.r."
        lan_kp = fmt_f(float(orp["online_ms_median"]), 2) if orp else (
            fmt_f(float(er["online_ms_median"]), 2) if er else "n.r."
        )
        off_ms = fmt_f(float(ofr["wall_ms"]), 1, comma=True) if ofr else "n.r."
        kg_ms = fmt_f(float(ofr["keygen_ms"]), 1, comma=True) if ofr else "n.r."
        rss_mb = fmt_int(float(ofr["peak_rss_kb"]) / 1024.0) if ofr else "n.r."
        st = (storage or {}).get(lv)
        store_mb = fmt_f(st / 1e6, 2) if st else "n.r."

        cpu_lines.append(
            f"    ML-DSA-{lv} & {f_sign} & {f_ver} & {lan_k1} & {lan_kp} & {off_ms} & {kg_ms} & {store_mb} & {rss_mb} \\\\"
        )

    arch_phrase = f" on {tex_escape(arch_label)}" if arch_label else ""

    thr_section = ""
    if thr_rows:
        base_rate = float(thr_rows[0]["att_per_sec_prep"]) if float(thr_rows[0]["att_per_sec_prep"]) > 0 else 1.0
        tlines: list[str] = []
        for tr in thr_rows:
            w = int(tr["workers"])
            tot_a = int(tr["total_attempts"])
            pmax = float(tr["prep_ms_max"])
            rate = float(tr["att_per_sec_prep"])
            ms_a = float(tr["ms_per_att_amortised"])
            sp = rate / base_rate
            tlines.append(
                f"    {w} & {tot_a} & {pmax:,.1f} & {ms_a:,.1f} & {rate:.2f} & {sp:.2f}$\\times$ \\\\"
            )
        tbody = "\n".join(tlines)
        thr_section = f"""
\\begin{{table}}[t]
  \\centering
  \\begin{{talltblr}}[
    caption = {{Offline multi-worker scaling{arch_phrase} (ML-DSA-44, $s = 64$).}},
    label = {{tab:scaling}},
    remark{{Note}} = {{Each worker (W) runs one independent single-threaded two-party pairing over TCP (1~core per party, $2W$ cores total, within a 16-core allocation); throughput and speedup use max worker wall time.}},
  ]{{
    width = \\linewidth,
    colspec = {{X[0.45,r] X[0.65,r] X[1.2,r] X[1.15,r] X[0.8,r] X[0.95,r]}},
    colsep = 3pt,
    row{{1}} = {{font=\\bfseries}},
    rows = {{valign=m}},
    hline{{1,2,Z}} = {{1pt}},
  }}
    W & Att. & Wall (ms) & Amort. & Att/s & Speedup \\\\
{tbody}
  \\end{{talltblr}}
\\end{{table}}
"""

    cbody = "\n".join(cpu_lines)
    return f"""\\begin{{table*}}[t]
  \\centering
  \\begin{{talltblr}}[
    caption = {{CPU times (ms), storage and peak RSS{arch_phrase} ($s = 64$).}},
    label = {{tab:cpu}},
    remark{{Note}} = {{Single-threaded: 1~core for single-party FIPS Sign/Ver (\\texttt{{mldsa-native}}); 1~core/party (2~cores, two TCP processes) for LAN, Off./att, Keygen. LAN: medians/sig ($K=1$, par.\\ $K$); Off./att: per attempt; Keygen: one-time; Store: per party/attempt; RSS: peak two-party memory.}},
  ]{{
    width = \\linewidth,
    colspec = {{X[1.3,l] X[1.05,r] X[1.0,r] X[1.05,r] X[1.2,r] X[1.05,r] X[1.05,r] X[1.05,r] X[1.05,r]}},
    colsep = 4pt,
    row{{1}} = {{font=\\bfseries}},
    rows = {{valign=m}},
    hline{{1,2,Z}} = {{1pt}},
  }}
    Level & FIPS Sign & FIPS Ver & LAN $K{{=}}1$ & LAN par.\\ $K$ & Off./att & Keygen & Store (MB) & RSS (MiB) \\\\
{cbody}
  \\end{{talltblr}}
\\end{{table*}}
""", thr_section.lstrip("\n")


def build_tab4_wan(
    wan_rows: list[dict[str, str]],
    e2e_rows: list[dict[str, str]],
    wan_map: dict[tuple[int, str, int, str], dict[str, str]],
    e2e_map: dict[tuple[int, str, int, str], dict[str, str]],
    arch_label: str = "",
    sec_wan_map: dict[tuple[int, str, int, str], dict[str, str]] | None = None,
    sec_e2e_map: dict[tuple[int, str, int, str], dict[str, str]] | None = None,
    sec_arch_label: str = "",
) -> tuple[str, list[dict[str, Any]]]:
    combined: list[dict[str, str]] = []
    for r in e2e_rows:
        if r.get("kind") == "tpc":
            combined.append(r)
    for r in wan_rows:
        if r.get("kind") == "tpc":
            combined.append(r)

    prof_order = {"lan": 0, "wan50": 1, "mobile": 2}
    mode_order = {"real": 0, "dealer": 1}
    combined.sort(
        key=lambda r: (
            int(r["level"]),
            prof_order.get(r["profile"], 9),
            mode_order.get(r["offline_mode"], 9),
            int(r["K"]),
        )
    )

    fig_points: list[dict[str, Any]] = []
    for r in combined:
        fig_points.append(
            {
                "rtt_ms": PROFILE_RTT_MS.get(r["profile"], 0.0),
                "profile": r["profile"],
                "level": int(r["level"]),
                "K": int(r["K"]),
                "offline_mode": r["offline_mode"],
                "median_ms": float(r["online_ms_median"]),
                "p95_ms": float(r["online_ms_p95"]),
                "mean_ms": float(r["online_ms_mean"]),
            }
        )

    has_secondary = sec_wan_map is not None
    p_lbl = tex_escape(arch_label) if arch_label else ""
    s_lbl = tex_escape(sec_arch_label) if sec_arch_label else "Sec."
    p_pfx = f"{p_lbl} " if p_lbl else ""

    lines: list[str] = []
    reps_seen: list[int] = []
    for lv in (44, 65, 87):
        kpar = DEFAULT_PAR_K[lv]
        for prof in ("lan", "wan50", "mobile"):
            rp = wan_map.get((lv, prof, kpar, "dealer")) or e2e_map.get((lv, prof, kpar, "real"))
            if rp is None:
                continue
            reps_seen.append(int(rp["M"]))
            r1 = wan_map.get((lv, prof, 1, "dealer"))
            att_s = f"{float(rp['attempts_mean']):.2f}"
            k1_s = f"{float(r1['online_ms_median']):.1f}" if r1 else "n.r."
            med_s = f"{float(rp['online_ms_median']):.1f}"
            p95_s = f"{float(rp['online_ms_p95']):.1f}"
            mean_s = f"{float(rp['online_ms_mean']):.1f}"
            plabel = PROFILE_LABELS.get(prof, prof)

            if has_secondary:
                srp = (sec_wan_map or {}).get((lv, prof, kpar, "dealer")) or (
                    (sec_e2e_map or {}).get((lv, prof, kpar, "real"))
                )
                smed_s = f"{float(srp['online_ms_median']):.1f}" if srp else "n.r."
                sp95_s = f"{float(srp['online_ms_p95']):.1f}" if srp else "n.r."
                lines.append(
                    f"    ML-DSA-{lv} & {plabel} & {kpar} & {att_s} & {k1_s} & "
                    f"{med_s} & {p95_s} & {mean_s} & {smed_s} & {sp95_s} \\\\"
                )
            else:
                lines.append(
                    f"    ML-DSA-{lv} & {plabel} & {kpar} & {att_s} & {k1_s} & "
                    f"{med_s} & {p95_s} & {mean_s} \\\\"
                )

    if not lines:
        if has_secondary:
            lines.append("    n.r. & n.r. & -- & -- & -- & -- & -- & -- & -- & -- \\\\")
        else:
            lines.append("    n.r. & n.r. & -- & -- & -- & -- & -- & -- \\\\")

    tpc_e2e = [r for r in e2e_rows if r.get("kind") == "tpc"]
    m_note = f"$M={fmt_math_int(reps_seen[0])}$ runs/row, " if reps_seen else ""
    real_note = ""
    if tpc_e2e:
        # Medians of the full-preprocessing runs on WAN-50, per level.
        real_meds = []
        for lv in (44, 65, 87):
            rr = [
                r for r in tpc_e2e
                if int(r.get("level", 0)) == lv and r.get("profile") == "wan50"
            ]
            if rr:
                real_meds.append(f"{float(rr[0]['online_ms_median']):.1f}")
        real_note = (
            f" Fixed-seed dealer state; full prep.\\"
            f" ($M={fmt_math_int(int(tpc_e2e[0]['M']))}$) gives {p_pfx}WAN-50 medians "
            f"{'/'.join(real_meds)}~ms."
            if len(real_meds) == 3
            else f" $M={fmt_math_int(int(tpc_e2e[0]['M']))}$ full-preprocessing runs match within variance."
        )

    if has_secondary:
        colspec = "X[1.35,l] X[0.95,l] X[0.4,r] X[0.65,r] X[1.05,r] X[1.0,r] X[0.95,r] X[1.05,r] X[1.05,r] X[1.0,r]"
        header = (
            f"    Level & Profile & $K$ & Att. & {p_pfx}$K{{=}}1$ & {p_pfx}Med. & "
            f"{p_pfx}p95 & {p_pfx}Mean & {s_lbl} Med. & {s_lbl} p95 \\\\"
        )
    else:
        colspec = "X[1.35,l] X[1.0,l] X[0.45,r] X[0.7,r] X[1.1,r] X[1.05,r] X[1.0,r] X[1.1,r]"
        header = (
            f"    Level & Profile & $K$ & Att. & {p_pfx}$K{{=}}1$ & {p_pfx}Med. & "
            f"{p_pfx}p95 & {p_pfx}Mean \\\\"
        )

    body = "\n".join(lines)
    tex = f"""\\begin{{table*}}[t]
  \\centering
  \\begin{{talltblr}}[
    caption = {{Emulated WAN online signing latency per signature (ms, two TCP processes).}},
    label = {{tab:wan}},
    remark{{Note}} = {{Two single-threaded TCP processes (1~core/party); LAN (0~ms), WAN-50 (50~ms, 400~Mbps), Mobile (100~ms, 50/200~Mbps); {m_note}100\\% FIPS~204 verified. Att.: attempts/sig; {p_pfx}$K{{=}}1$ seq.\\ median, others par.\\ $K \\in \\{{4,5,4\\}}$.{real_note}}},
  ]{{
    width = \\linewidth,
    colspec = {{{colspec}}},
    colsep = 3pt,
    row{{1}} = {{font=\\bfseries}},
    rows = {{valign=m}},
    hline{{1,2,Z}} = {{1pt}},
  }}
{header}
{body}
  \\end{{talltblr}}
\\end{{table*}}
"""
    return tex, fig_points


def _summarize_two_role_sign(r0_path: str, r1_path: str) -> dict[str, Any] | None:
    """Summarize per-signature rows from both roles of a real-link signing run.

    In a back-to-back loop over a real link, one party acts as initiator
    (about 2 RTT per request) and the other as responder (about 1 RTT); the
    mean of the two medians matches the emulator's symmetric 1.5 RTT latency.
    """
    t0 = [r for r in read_csv_rows(r0_path) if r.get("kind") == "tpc"]
    t1 = [r for r in read_csv_rows(r1_path) if r.get("kind") == "tpc"]
    if not t0 or not t1:
        return None
    med0 = statistics.median(float(r["online_ms"]) for r in t0)
    med1 = statistics.median(float(r["online_ms"]) for r in t1)
    init_med = max(med0, med1)
    resp_med = min(med0, med1)
    mean_med = 0.5 * (init_med + resp_med)
    att_med = statistics.median(float(r["attempts"]) for r in t0)
    v0 = sum(int(r["verified"]) for r in t0)
    v1 = sum(int(r["verified"]) for r in t1)
    m_count = min(len(t0), len(t1))
    return {
        "K": int(t0[0]["K"]),
        "M": m_count,
        "r0_med_ms": med0,
        "r1_med_ms": med1,
        "init_med_ms": init_med,
        "resp_med_ms": resp_med,
        "mean_med_ms": mean_med,
        "att_med": att_med,
        "verified": min(v0, v1),
        "all_verified": (v0 == len(t0)) and (v1 == len(t1)),
    }


def _summarize_emu_sign(path: str) -> dict[str, Any] | None:
    rows = [r for r in read_csv_rows(path) if r.get("kind") == "tpc"]
    if not rows:
        return None
    med_ms = statistics.median(float(r["online_ms"]) for r in rows)
    att_med = statistics.median(float(r["attempts"]) for r in rows)
    verified = sum(int(r["verified"]) for r in rows)
    return {
        "K": int(rows[0]["K"]),
        "M": len(rows),
        "med_ms": med_ms,
        "att_med": att_med,
        "verified": verified,
        "all_verified": verified == len(rows),
    }


def _summarize_two_role_offline(r0_path: str, r1_path: str) -> dict[str, Any] | None:
    rows0 = read_csv_rows(r0_path)
    rows1 = read_csv_rows(r1_path)
    if not rows0 and not rows1:
        return None
    r0 = rows0[0] if rows0 else rows1[0]
    r1 = rows1[0] if rows1 else rows0[0]
    wall_ms = max(float(r0["wall_ms"]), float(r1["wall_ms"]))
    cpu_ms = float(r0["p0_cpu_ms"])
    server_cpu_ms = float(r1["p1_cpu_ms"])
    keygen_s = max(float(r0["keygen_ms"]), float(r1["keygen_ms"])) / 1000.0
    r0_rss_kb = float(r0.get("p0_peak_rss_kb") or r0["peak_rss_kb"])
    r1_rss_kb = float(r1.get("p1_peak_rss_kb") or r1["peak_rss_kb"])
    return {
        "s": int(r0["s"]),
        "wall_ms": wall_ms,
        "cpu_ms": cpu_ms,
        "server_cpu_ms": server_cpu_ms,
        "keygen_s": keygen_s,
        "rss_mb": r0_rss_kb / 1024.0,
        "server_rss_mb": r1_rss_kb / 1024.0,
        "bytes_per_att": float(r0["total_bytes"]),
    }


def _summarize_emu_offline(path: str) -> dict[str, Any] | None:
    rows = read_csv_rows(path)
    if not rows:
        return None
    r = rows[0]
    return {
        "s": int(r["s"]),
        "wall_ms": float(r["wall_ms"]),
        "p0_cpu_ms": float(r["p0_cpu_ms"]),
        "p1_cpu_ms": float(r["p1_cpu_ms"]),
        "keygen_s": float(r["keygen_ms"]) / 1000.0,
        "rss_mb": float(r["peak_rss_kb"]) / 1024.0,
        "bytes_per_att": float(r["total_bytes"]),
    }


def load_real_deployments(real_dir: str) -> dict[str, Any] | None:
    """Load scrubbed real-deployment CSVs from real_dir if present."""
    if not real_dir or not os.path.isdir(real_dir):
        return None

    data: dict[str, Any] = {}

    wan_dir = os.path.join(real_dir, "wan_x86")
    if os.path.isdir(wan_dir):
        meta_rows = read_csv_rows(os.path.join(wan_dir, "meta.csv"))
        wan_sign_par: dict[int, dict[str, Any]] = {}
        wan_sign_k1: dict[int, dict[str, Any]] = {}
        emu_sign_par: dict[int, dict[str, Any]] = {}
        emu_sign_k1: dict[int, dict[str, Any]] = {}
        wan_off: dict[int, dict[str, Any]] = {}
        emu_off: dict[int, dict[str, Any]] = {}
        for lv in (44, 65, 87):
            kpar = DEFAULT_PAR_K[lv]
            rec = _summarize_two_role_sign(
                os.path.join(wan_dir, f"sign_L{lv}_K{kpar}_r0.csv"),
                os.path.join(wan_dir, f"sign_L{lv}_K{kpar}_r1.csv"),
            )
            if rec:
                wan_sign_par[lv] = rec
            rec1 = _summarize_two_role_sign(
                os.path.join(wan_dir, f"sign_L{lv}_K1_r0.csv"),
                os.path.join(wan_dir, f"sign_L{lv}_K1_r1.csv"),
            )
            if rec1:
                wan_sign_k1[lv] = rec1
            erec = _summarize_emu_sign(os.path.join(wan_dir, f"emu_sign_L{lv}_K{kpar}.csv"))
            if erec:
                emu_sign_par[lv] = erec
            erec1 = _summarize_emu_sign(os.path.join(wan_dir, f"emu_sign_L{lv}_K1.csv"))
            if erec1:
                emu_sign_k1[lv] = erec1
            orec = _summarize_two_role_offline(
                os.path.join(wan_dir, f"off_L{lv}_r0.csv"),
                os.path.join(wan_dir, f"off_L{lv}_r1.csv"),
            )
            if orec:
                wan_off[lv] = orec
            eorec = _summarize_emu_offline(os.path.join(wan_dir, f"emu_off_L{lv}.csv"))
            if eorec:
                emu_off[lv] = eorec
        if wan_sign_par or emu_sign_par or wan_off or emu_off:
            data["wan_x86"] = {
                "meta": meta_rows[0] if meta_rows else {},
                "sign_par": wan_sign_par,
                "sign_k1": wan_sign_k1,
                "emu_sign_par": emu_sign_par,
                "emu_sign_k1": emu_sign_k1,
                "offline": wan_off,
                "emu_offline": emu_off,
            }

    for key in ("phone_pixel8a", "phone_pixel6pro"):
        pdir = os.path.join(real_dir, key)
        if not os.path.isdir(pdir):
            continue
        meta_rows = read_csv_rows(os.path.join(pdir, "meta.csv"))
        sign_par: dict[int, dict[str, Any]] = {}
        off: dict[int, dict[str, Any]] = {}
        for lv in (44, 65, 87):
            kpar = DEFAULT_PAR_K[lv]
            r0_p = os.path.join(pdir, f"sign_L{lv}_K{kpar}_r0.csv")
            r1_p = os.path.join(pdir, f"sign_L{lv}_K{kpar}_r1.csv")
            if not os.path.isfile(r0_p):
                r0_p = os.path.join(pdir, f"remote_sign_L{lv}_rows.csv")
            if not os.path.isfile(r1_p):
                r1_p = os.path.join(pdir, f"server_sign_L{lv}_rows.csv")
            rec = _summarize_two_role_sign(r0_p, r1_p)
            if rec:
                sign_par[lv] = rec
            or0_p = os.path.join(pdir, f"off_L{lv}_r0.csv")
            or1_p = os.path.join(pdir, f"off_L{lv}_r1.csv")
            if not os.path.isfile(or0_p):
                or0_p = os.path.join(pdir, f"remote_offline_L{lv}.csv")
            if not os.path.isfile(or1_p):
                or1_p = os.path.join(pdir, f"server_offline_L{lv}.csv")
            orec = _summarize_two_role_offline(or0_p, or1_p)
            if orec:
                off[lv] = orec
        if sign_par or off:
            data[key] = {
                "meta": meta_rows[0] if meta_rows else {},
                "sign_par": sign_par,
                "offline": off,
            }

    return data if data else None


def build_tab5_real(real_data: dict[str, Any]) -> str:
    """Build single-column Table 5 summarizing real WAN and phone deployments."""
    wan = real_data.get("wan_x86", {})
    p8a = real_data.get("phone_pixel8a", {})
    p6p = real_data.get("phone_pixel6pro", {})

    def cell_ms(mapping: dict[int, dict[str, Any]], lv: int, field: str) -> str:
        rec = mapping.get(lv)
        if not rec or field not in rec:
            return "--"
        return f"{float(rec[field]):.1f}"

    def cell_off_s(mapping: dict[int, dict[str, Any]], lv: int) -> str:
        rec = mapping.get(lv)
        if not rec or "wall_ms" not in rec:
            return "--"
        return f"{float(rec['wall_ms']) / 1000.0:.2f}"

    def fmt_row(label: str, vals: list[str]) -> str:
        return f"    {label} & {vals[0]} & {vals[1]} & {vals[2]} \\\\"

    levels = (44, 65, 87)
    rows_tex = [
        fmt_row("VM WAN, initiator", [cell_ms(wan.get("sign_par", {}), lv, "init_med_ms") for lv in levels]),
        fmt_row("VM WAN, responder", [cell_ms(wan.get("sign_par", {}), lv, "resp_med_ms") for lv in levels]),
        fmt_row("Emulated WAN-50", [cell_ms(wan.get("emu_sign_par", {}), lv, "med_ms") for lv in levels]),
        fmt_row("Pixel 8a, initiator", [cell_ms(p8a.get("sign_par", {}), lv, "init_med_ms") for lv in levels]),
        fmt_row("Pixel 6 Pro, initiator", [cell_ms(p6p.get("sign_par", {}), lv, "init_med_ms") for lv in levels]),
        fmt_row("VM WAN offline (s/att)", [cell_off_s(wan.get("offline", {}), lv) for lv in levels]),
        fmt_row("Emulated offline (s/att)", [cell_off_s(wan.get("emu_offline", {}), lv) for lv in levels]),
        fmt_row("Pixel 8a offline (s/att)", [cell_off_s(p8a.get("offline", {}), lv) for lv in levels]),
        fmt_row("Pixel 6 Pro offline (s/att)", [cell_off_s(p6p.get("offline", {}), lv) for lv in levels]),
    ]

    # Build concise single-column note (under four lines)
    wan_meta = wan.get("meta", {})
    p8a_meta = p8a.get("meta", {})
    p6p_meta = p6p.get("meta", {})


    def _rtt(meta: dict[str, str], key: str) -> str:
        return f"{float(meta[key]):.1f}" if meta.get(key) else "n.r."

    vm_rtt_str = _rtt(wan_meta, "rtt_avg_ms")
    phone_rtt_avg = f"{_rtt(p8a_meta, 'rtt_avg_ms')}/{_rtt(p6p_meta, 'rtt_avg_ms')}"
    phone_rtt_min = f"{_rtt(p8a_meta, 'rtt_min_ms')}/{_rtt(p6p_meta, 'rtt_min_ms')}"

    vm_m_set = {wan.get("sign_par", {})[lv]["M"] for lv in levels if lv in wan.get("sign_par", {})}
    vm_m_str = str(next(iter(vm_m_set))) if len(vm_m_set) == 1 else "/".join(
        str(wan["sign_par"][lv]["M"]) for lv in levels if lv in wan.get("sign_par", {})
    )
    phone_m_str = "/".join(
        str(p8a["sign_par"][lv]["M"]) for lv in levels if lv in p8a.get("sign_par", {})
    )

    all_runs: list[dict[str, Any]] = []
    for grp in (
        wan.get("sign_par", {}),
        wan.get("emu_sign_par", {}),
        p8a.get("sign_par", {}),
        p6p.get("sign_par", {}),
    ):
        all_runs.extend(grp.values())
    ver_str = "all verified" if all_runs and all(r["all_verified"] for r in all_runs) else "check failed"

    p8a_off44 = p8a.get("offline", {}).get(44)
    p6p_off44 = p6p.get("offline", {}).get(44)
    rss_vals = [round(r["rss_mb"]) for r in (p8a_off44, p6p_off44) if r]
    if rss_vals and len(set(rss_vals)) == 1:
        rss_str = f"{rss_vals[0]}~MiB"
    elif rss_vals:
        rss_str = "/".join(str(v) for v in rss_vals) + "~MiB"
    else:
        rss_str = "n.r."

    cpu_str = "/".join(
        f"{r['cpu_ms'] / 1000.0:.2f}" for r in (p8a_off44, p6p_off44) if r
    )
    phone_kg_str = "/".join(
        f"{r['keygen_s']:.1f}" for r in (p8a_off44, p6p_off44) if r
    )
    vm_kg_str = "/".join(
        f"{wan['offline'][lv]['keygen_s']:.1f}" for lv in levels if lv in wan.get("offline", {})
    )

    note = (
        f"1~core/party (single-threaded). "
        f"VM: two cloud VMs, RTT {vm_rtt_str}~ms. Phones (Pixel 8a/6 Pro): "
        f"Wi-Fi to VM, RTT {phone_rtt_avg}~ms mean ({phone_rtt_min} min). "
        f"$K{{=}}4/5/4$; $M{{=}}{vm_m_str}$ (VM), ${phone_m_str}$ (phones); {ver_str}. "
        f"Online: seeded state, durable log on; phone offline: ML-DSA-44. "
        f"Phones: {rss_str} RSS, {cpu_str}~s CPU/att, keygen "
        f"{phone_kg_str}~s (VM {vm_kg_str}~s)."
    )

    body = "\n".join(rows_tex)
    return f"""\\begin{{table}}[t]
  \\centering
  \\begin{{talltblr}}[
    caption = {{Real deployments: signing latency (ms) and offline cost.}},
    label = {{tab:real}},
    remark{{Note}} = {{{note}}},
  ]{{
    width = \\linewidth,
    colspec = {{X[2.8,l] X[0.75,r] X[0.75,r] X[0.75,r]}},
    colsep = 3pt,
    row{{1}} = {{font=\\bfseries}},
    rows = {{valign=m}},
    hline{{1,2,Z}} = {{1pt}},
    hline{{7}} = {{0.4pt}},
  }}
    Setting & 44 & 65 & 87 \\\\
{body}
  \\end{{talltblr}}
\\end{{table}}
"""


def write_figure_files(
    tex_dir: str,
    fig_points: list[dict[str, Any]],
    off_map: dict[tuple[int, int], dict[str, str]],
    trip_map: dict[tuple[int, int, str, str], dict[str, str]],
) -> None:
    # 1. WAN latency figure data
    wan_dat = os.path.join(tex_dir, "fig_wan_latency.dat")
    with open(wan_dat, "w", encoding="utf-8") as fp:
        fp.write("rtt_ms profile level K offline_mode median_ms p95_ms mean_ms\n")
        for pt in fig_points:
            fp.write(
                f"{pt['rtt_ms']:.1f} {pt['profile']} {pt['level']} {pt['K']} "
                f"{pt['offline_mode']} {pt['median_ms']:.3f} {pt['p95_ms']:.3f} {pt['mean_ms']:.3f}\n"
            )

    # 2. Offline breakdown figure data (ML-DSA-44, s=64)
    off_dat = os.path.join(tex_dir, "fig_offline_breakdown.dat")
    with open(off_dat, "w", encoding="utf-8") as fp:
        fp.write("label triples_mb gmw_mb tables_mb commits_mb edabits_mb total_mb\n")
        r44 = off_map.get((44, 64))
        if r44:
            fp.write(
                f"Ours_meas {float(r44['triples_bytes'])/1e6:.3f} {float(r44['gmw_bytes'])/1e6:.3f} "
                f"{float(r44['tables_bytes'])/1e6:.3f} {float(r44['commits_bytes'])/1e6:.3f} "
                f"0.000 {float(r44['total_bytes'])/1e6:.3f}\n"
            )
            fp.write(
                f"Ours_0.2 0.000 0.000 0.000 0.000 0.000 {float(r44['priced_bytes'])/1e6:.3f}\n"
            )
        for cot_mode, tag in (("model", "Trip_all_0.2"), ("measured", "Trip_all_meas")):
            tr = trip_map.get((44, 64, "allin", cot_mode))
            if tr:
                fp.write(
                    f"{tag} {float(tr['prep_bytes'])/1e6:.3f} "
                    f"{(float(tr['open_bytes']) + float(tr['gmw_bytes']))/1e6:.3f} "
                    f"{float(tr['garble_bytes'])/1e6:.3f} 0.000 "
                    f"{float(tr['edabits_bytes'])/1e6:.3f} {float(tr['offline_total_mb']):.3f}\n"
                )

    # 3. pgfplots figure for ML-DSA-44 latency vs profile
    # Select best available ML-DSA-44 parallel-K points per profile (prefer dealer high-M)
    by_prof: dict[str, dict[str, Any]] = {}
    for pt in fig_points:
        if pt["level"] == 44 and pt["K"] == DEFAULT_PAR_K[44]:
            cur = by_prof.get(pt["profile"])
            if cur is None or (cur["offline_mode"] != "dealer" and pt["offline_mode"] == "dealer"):
                by_prof[pt["profile"]] = pt

    plot_dat = os.path.join(tex_dir, "fig_wan_plot44.dat")
    with open(plot_dat, "w", encoding="utf-8") as fp:
        fp.write("profile rtt_ms median_ms p95_ms mean_ms\n")
        for prof in ("lan", "wan50", "mobile"):
            if prof in by_prof:
                pt = by_prof[prof]
                fp.write(
                    f"{prof} {pt['rtt_ms']:.1f} {pt['median_ms']:.2f} "
                    f"{pt['p95_ms']:.2f} {pt['mean_ms']:.2f}\n"
                )

    fig_tex = os.path.join(tex_dir, "fig_wan_latency.tex")
    coords_med = " ".join(
        f"({p},{by_prof[p]['median_ms']:.2f})" for p in ("lan", "wan50", "mobile") if p in by_prof
    )
    coords_p95 = " ".join(
        f"({p},{by_prof[p]['p95_ms']:.2f})" for p in ("lan", "wan50", "mobile") if p in by_prof
    )
    xlabels = ",".join(p for p in ("lan", "wan50", "mobile") if p in by_prof)
    if not coords_med:
        coords_med = "(lan,0)"
        coords_p95 = "(lan,0)"
        xlabels = "lan"

    with open(fig_tex, "w", encoding="utf-8") as fp:
        fp.write(
            f"""\\begin{{figure}}[htbp]
\\centering
\\begin{{tikzpicture}}
\\begin{{axis}}[
  ybar,
  bar width=14pt,
  width=0.72\\linewidth,
  height=5.2cm,
  ylabel={{Online latency per signature (ms)}},
  symbolic x coords={{{xlabels}}},
  xtick=data,
  ymin=0,
  enlarge x limits=0.35,
  legend style={{at={{(0.02,0.96)}},anchor=north west,draw=none,fill=none}},
  nodes near coords,
  nodes near coords style={{font=\\scriptsize}},
  ymajorgrids=true,
  grid style=dashed,
]
\\addplot coordinates {{{coords_med}}};
\\addplot coordinates {{{coords_p95}}};
\\legend{{Median ($K=4$), p95 ($K=4$)}}
\\end{{axis}}
\\end{{tikzpicture}}
\\caption{{ML-DSA-44 emulated WAN online signing latency per signature ($K = 4$ parallel attempts).}}
\\label{{fig:wan}}
\\end{{figure}}
"""
        )


def _level_range_macros(macros):
    """Lo/Hi macros for every per-level family.

    A family is a set of macros that differ only in the level tag (FF, SF,
    ES at the same position).  Text that quotes a range over the three
    levels must use the true minimum and maximum, which need not be the
    ML-DSA-44 and ML-DSA-87 values (ML-DSA-65 uses the larger table domain).
    For each family whose three values are numeric, this emits
    <prefix>Lo<suffix> and <prefix>Hi<suffix> with the original formatting.
    """
    values = dict(macros)
    out = []
    seen = set()
    for name, _ in macros:
        start = 0
        while True:
            i = name.find("FF", start)
            if i < 0:
                break
            start = i + 1
            prefix, suffix = name[:i], name[i + 2:]
            family = [prefix + tag + suffix for tag in ("FF", "SF", "ES")]
            if (prefix, suffix) in seen or not all(m in values for m in family):
                continue
            try:
                nums = [float(str(values[m]).replace(",", "")) for m in family]
            except ValueError:
                continue
            seen.add((prefix, suffix))
            lo = family[nums.index(min(nums))]
            hi = family[nums.index(max(nums))]
            for kind, src in (("Lo", lo), ("Hi", hi)):
                new = prefix + kind + suffix
                if new not in values:
                    out.append((new, values[src]))
    return out


def write_numbers_tex(
    out_path: str,
    off_rows: list[dict[str, str]],
    off_map: dict[tuple[int, int], dict[str, str]],
    trip_map: dict[tuple[int, int, str, str], dict[str, str]],
    fips_rows: list[dict[str, str]],
    fips_map: dict[int, dict[str, str]],
    onl_rows: list[dict[str, str]],
    onl_map: dict[tuple[int, str, int, str], dict[str, str]],
    wan_rows: list[dict[str, str]],
    wan_map: dict[tuple[int, str, int, str], dict[str, str]],
    e2e_rows: list[dict[str, str]],
    e2e_map: dict[tuple[int, str, int, str], dict[str, str]],
    thr_rows: list[dict[str, str]],
    ver_rows: list[dict[str, str]],
    macro_suffix: str = "",
    real_data: dict[str, Any] | None = None,
    abl_rows: list[dict[str, str]] | None = None,
    storage: dict[int, int] | None = None,
    quoted_rows: list[dict[str, str]] | None = None,
    off_b13_map: dict[tuple[int, int], dict[str, str]] | None = None,
) -> None:
    macros: list[tuple[str, str]] = []

    def add(name: str, val: str) -> None:
        macros.append((f"{name}{macro_suffix}", val))

    # Exact per-party online payload bytes per attempt
    for lv, tag in LEVEL_TAGS:
        add(f"tpcOnlineBytes{tag}", f"{EXACT_ONLINE_PAYLOAD[lv][3]:,}")

    # Preprocessed storage per party per attempt (MB)
    for lv, tag in LEVEL_TAGS:
        if storage and lv in storage:
            add(f"tpcStorageMb{tag}", f"{storage[lv] / 1e6:.2f}")

    # Offline cost-model ablations at the measured COT rate (s = 64)
    abl_names = {"as_implemented": "Impl", "fq_mac_edabit": "Edabit", "gc_release_r4": "Gc"}
    for ar in abl_rows or []:
        name = abl_names.get(ar.get("variant", ""))
        tag = dict(LEVEL_TAGS).get(int(ar.get("level", "0") or 0))
        if name is None or tag is None or ar.get("s") != "64":
            continue
        add(f"tpcAbl{name}{tag}", f"{float(ar['offline_mb_per_att']):.2f}")
        if name != "Impl":
            add(f"tpcAbl{name}Pct{tag}", f"{float(ar['delta_pct_vs_a']):+.1f}")

    # Experiment counts and verification totals
    tpc_wan = [r for r in wan_rows if r.get("kind") == "tpc"]
    tpc_onl = [r for r in onl_rows if r.get("kind") == "tpc"]
    tpc_e2e = [r for r in e2e_rows if r.get("kind") == "tpc"]

    if tpc_wan:
        add("tpcOnlineReps", f"{int(tpc_wan[0]['M']):,}")
    elif tpc_onl:
        add("tpcOnlineReps", f"{int(tpc_onl[0]['M']):,}")
    if tpc_e2e:
        add("tpcRealReps", f"{int(tpc_e2e[0]['M']):,}")
    if fips_rows:
        add("tpcFipsIters", f"{int(fips_rows[0]['iters']):,}")
    off_ref = off_map.get((44, 64)) or (off_rows[0] if off_rows else None)
    if off_ref:
        add("tpcOfflineGroups", f"{int(off_ref['groups']):,}")
    if ver_rows:
        add("tpcTestSuiteCount", f"{len(ver_rows):,}")

    total_verified = sum(int(r["accepted"]) for r in ver_rows) + sum(
        int(r["verified_count"]) for r in tpc_e2e + tpc_onl + tpc_wan
    )
    if total_verified > 0:
        add("tpcTotalVerified", f"{total_verified:,}")

    # Online communication, Triptych ratios, and framed per-signature traffic
    for lv, tag in LEVEL_TAGS:
        tr = trip_map.get((lv, 40, "reported", "model"))
        if tr:
            p2 = int(tr["online_p2_bytes"])
            add(f"tpcTriptychOnline{tag}", f"{p2:,}")
            add(f"tpcOnlineRatio{tag}", f"{p2 / EXACT_ONLINE_PAYLOAD[lv][3]:.1f}")

    for lv, tag in LEVEL_TAGS:
        r1 = wan_map.get((lv, "lan", 1, "dealer")) or onl_map.get((lv, "lan", 1, "dealer"))
        if r1:
            add(f"tpcOnlineSigBytes{tag}", f"{round(float(r1['online_bytes_per_sig_mean'])):,}")
    for lv, tag in LEVEL_TAGS:
        kpar = DEFAULT_PAR_K[lv]
        rp = (
            wan_map.get((lv, "lan", kpar, "dealer"))
            or onl_map.get((lv, "lan", kpar, "dealer"))
            or e2e_map.get((lv, "lan", kpar, "real"))
        )
        if rp:
            add(f"tpcOnlineSigBytesKPar{tag}", f"{round(float(rp['online_bytes_per_sig_mean'])):,}")
    for lv, tag in LEVEL_TAGS:
        r1 = wan_map.get((lv, "lan", 1, "dealer")) or onl_map.get((lv, "lan", 1, "dealer"))
        if r1:
            add(f"tpcAttMeanKOne{tag}", f"{float(r1['attempts_mean']):.2f}")
    for lv, tag in LEVEL_TAGS:
        kpar = DEFAULT_PAR_K[lv]
        rp = (
            wan_map.get((lv, "lan", kpar, "dealer"))
            or onl_map.get((lv, "lan", kpar, "dealer"))
            or e2e_map.get((lv, "lan", kpar, "real"))
        )
        if rp:
            add(f"tpcAttMeanKPar{tag}", f"{float(rp['attempts_mean']):.2f}")

    # Offline communication breakdown and Triptych comparisons (s = 64 and s = 40)
    if off_ref:
        add("tpcCotBitsMeas", f"{float(off_ref['cot_bits']):.3f}")
        add("tpcTripleBitsMeas", f"{float(off_ref['triple_bits']):.1f}")
        add("tpcSetupMb", f"{float(off_ref['setup_bytes']) / 1e6:.2f}")

    trip_pcts: list[float] = []
    save_s64: list[float] = []
    save_s40: list[float] = []
    trip_time_pcts: list[float] = []
    tab_time_pcts: list[float] = []
    rss_gibs: list[float] = []

    for lv, tag in LEVEL_TAGS:
        r64 = off_map.get((lv, 64))
        if r64:
            tot = float(r64["total_bytes"])
            tri = float(r64["triples_bytes"])
            add(f"tpcOfflineMb{tag}Meas", f"{tot / 1e6:.2f}")
            add(f"tpcOfflineMb{tag}Priced", f"{float(r64['priced_bytes']) / 1e6:.2f}")
            add(f"tpcOffTrip{tag}", f"{tri / 1e6:.2f}")
            add(f"tpcOffTab{tag}", f"{float(r64['tables_bytes']) / 1e6:.2f}")
            add(f"tpcOffGmw{tag}", f"{float(r64['gmw_bytes']) / 1e6:.2f}")
            add(f"tpcOffCom{tag}", f"{float(r64['commits_bytes']) / 1e6:.2f}")
            add(f"tpcKgMb{tag}", f"{float(r64['keygen_bytes']) / 1e6:.1f}")
            add(f"tpcOffSec{tag}", f"{float(r64['wall_ms']) / 1000.0:.2f}")
            add(f"tpcKgSec{tag}", f"{float(r64['keygen_ms']) / 1000.0:.1f}")
            if tot > 0:
                trip_pcts.append(100.0 * tri / tot)
            wall = float(r64["wall_ms"])
            if wall > 0:
                trip_time_pcts.append(100.0 * float(r64["triples_ms"]) / wall)
                tab_time_pcts.append(100.0 * float(r64["tables_ms"]) / wall)
            rss_gibs.append(float(r64["peak_rss_kb"]) / (1024.0 * 1024.0))

            tr_am = trip_map.get((lv, 64, "allin", "measured"))
            if tr_am:
                add(f"tpcTripAllMeasSFo{tag}", f"{float(tr_am['offline_total_mb']):.2f}")
                t_bytes = float(tr_am["offline_total_bytes"])
                if t_bytes > 0:
                    sav = 100.0 * (1.0 - tot / t_bytes)
                    save_s64.append(sav)
                    add(f"tpcOffSaveSFo{tag}", f"{sav:.1f}")
            tr_a0 = trip_map.get((lv, 64, "allin", "model"))
            if tr_a0:
                add(f"tpcTripAllModelSFo{tag}", f"{float(tr_a0['offline_total_mb']):.2f}")
            tr_r0 = trip_map.get((lv, 64, "reported", "model"))
            if tr_r0:
                add(f"tpcTripRepModelSFo{tag}", f"{float(tr_r0['offline_total_mb']):.2f}")

        r40 = off_map.get((lv, 40))
        if r40:
            tot40 = float(r40["total_bytes"])
            add(f"tpcOffMeasSForty{tag}", f"{tot40 / 1e6:.2f}")
            add(f"tpcOffPricedSForty{tag}", f"{float(r40['priced_bytes']) / 1e6:.2f}")
            add(f"tpcOffSecForty{tag}", f"{float(r40['wall_ms']) / 1000.0:.2f}")
            tr_am40 = trip_map.get((lv, 40, "allin", "measured"))
            if tr_am40:
                add(f"tpcTripAllMeasSForty{tag}", f"{float(tr_am40['offline_total_mb']):.2f}")
                t_bytes40 = float(tr_am40["offline_total_bytes"])
                if t_bytes40 > 0:
                    sav40 = 100.0 * (1.0 - tot40 / t_bytes40)
                    save_s40.append(sav40)
                    add(f"tpcOffSaveSForty{tag}", f"{sav40:.1f}")
            tr_rm40 = trip_map.get((lv, 40, "reported", "measured"))
            if tr_rm40:
                add(f"tpcTripRepMeasSForty{tag}", f"{float(tr_rm40['offline_total_mb']):.2f}")

    if trip_pcts:
        add("tpcOffTripPctMin", f"{min(trip_pcts):.1f}")
        add("tpcOffTripPctMax", f"{max(trip_pcts):.1f}")
    if save_s64:
        add("tpcOffSaveSFoMin", f"{min(save_s64):.1f}")
        add("tpcOffSaveSFoMax", f"{max(save_s64):.1f}")
    if save_s40:
        add("tpcOffSaveSFortyMin", f"{min(save_s40):.1f}")
        add("tpcOffSaveSFortyMax", f"{max(save_s40):.1f}")

    # Emulated WAN latencies (parallel K, sequential K=1, real-offline e2e)
    wan_spds: list[float] = []
    for lv, tag in LEVEL_TAGS:
        kpar = DEFAULT_PAR_K[lv]
        for prof, ptag in (("lan", "Lan"), ("wan50", "WanFifty"), ("mobile", "Mobile")):
            rp = wan_map.get((lv, prof, kpar, "dealer")) or e2e_map.get((lv, prof, kpar, "real"))
            if rp:
                add(f"tpc{ptag}Med{tag}", f"{float(rp['online_ms_median']):.1f}")
                add(f"tpc{ptag}Pnt{tag}", f"{float(rp['online_ms_p95']):.1f}")
        w1 = wan_map.get((lv, "wan50", 1, "dealer"))
        wp = wan_map.get((lv, "wan50", kpar, "dealer"))
        if w1:
            add(f"tpcWanFiftyKOne{tag}", f"{float(w1['online_ms_median']):.1f}")
            if (w1.get("online_ms_mean") or "").strip():
                add(f"tpcWanFiftyKOneMean{tag}", f"{float(w1['online_ms_mean']):.1f}")
        if w1 and wp and float(wp["online_ms_median"]) > 0:
            wan_spds.append(float(w1["online_ms_median"]) / float(wp["online_ms_median"]))
        er = e2e_map.get((lv, "wan50", kpar, "real"))
        if er:
            add(f"tpcWanFiftyReal{tag}", f"{float(er['online_ms_median']):.1f}")

    if wan_spds:
        add("tpcWanFiftySpdMin", f"{min(wan_spds):.1f}")
        add("tpcWanFiftySpdMax", f"{max(wan_spds):.1f}")

    # Triptych quoted WAN-50 online latency and ratio vs sequential mean per signature
    trip_quoted: dict[int, dict[str, str]] = {}
    for qr in quoted_rows or []:
        if qr.get("scheme") == "Triptych_quoted":
            trip_quoted[int(qr["level"])] = qr
    for lv, tag in LEVEL_TAGS:
        qr = trip_quoted.get(lv)
        if not qr:
            continue
        sig_ms_raw = (qr.get("wan50_ms_per_sig") or "").strip()
        if sig_ms_raw:
            sig_ms = float(sig_ms_raw)
            add(f"tpcTripWanSigMs{tag}", f"{round(sig_ms):,}")
            w1 = wan_map.get((lv, "wan50", 1, "dealer"))
            if w1 and (w1.get("online_ms_mean") or "").strip():
                w1_mean = float(w1["online_ms_mean"])
                if w1_mean > 0:
                    add(f"tpcTripWanSigRatio{tag}", f"{sig_ms / w1_mean:.2f}")
        if lv == 44:
            att_ms_raw = (qr.get("wan50_ms_per_att") or "").strip()
            if att_ms_raw:
                add("tpcTripWanAttMsFF", f"{float(att_ms_raw):.1f}")

    # Optional Ferret LPN set b13 offline preprocessing comparison (s = 64)
    if off_b13_map:
        for lv, tag in LEVEL_TAGS:
            rb13 = off_b13_map.get((lv, 64))
            if not rb13:
                continue
            tot13 = float(rb13["total_bytes"])
            wall13 = float(rb13["wall_ms"])
            add(f"tpcOffMbBThirteen{tag}", f"{tot13 / 1e6:.2f}")
            add(f"tpcOffSecBThirteen{tag}", f"{wall13 / 1000.0:.2f}")
            r12 = off_map.get((lv, 64))
            if r12:
                tot12 = float(r12["total_bytes"])
                wall12 = float(r12["wall_ms"])
                if tot12 > 0:
                    save_pct = 100.0 * (1.0 - tot13 / tot12)
                    add(f"tpcOffBThirteenSavePct{tag}", f"{save_pct:.1f}")
                if wall12 > 0:
                    time_pct = 100.0 * (wall13 / wall12 - 1.0)
                    add(f"tpcOffBThirteenTimePct{tag}", f"{round(time_pct)}")

    # Single-party FIPS 204 baselines and LAN CPU medians
    for lv, tag in LEVEL_TAGS:
        fr = fips_map.get(lv)
        if fr:
            add(f"tpcFipsSignMs{tag}", f"{float(fr['sign_ms_median']):.3f}")
            add(f"tpcFipsVerMs{tag}", f"{float(fr['verify_ms_median']):.3f}")
        r1 = wan_map.get((lv, "lan", 1, "dealer")) or onl_map.get((lv, "lan", 1, "dealer"))
        if r1:
            add(f"tpcLanKOneMed{tag}", f"{float(r1['online_ms_median']):.1f}")
        kpar = DEFAULT_PAR_K[lv]
        rp = (
            wan_map.get((lv, "lan", kpar, "dealer"))
            or onl_map.get((lv, "lan", kpar, "dealer"))
            or e2e_map.get((lv, "lan", kpar, "real"))
        )
        if rp:
            add(f"tpcLanKParMed{tag}", f"{float(rp['online_ms_median']):.1f}")

    # Offline time breakdown shares and peak RSS (GiB)
    if trip_time_pcts:
        add("tpcOffTripTimeMin", f"{round(min(trip_time_pcts))}")
        add("tpcOffTripTimeMax", f"{round(max(trip_time_pcts))}")
    if tab_time_pcts:
        add("tpcOffTabTimeMin", f"{round(min(tab_time_pcts))}")
        add("tpcOffTabTimeMax", f"{round(max(tab_time_pcts))}")
    if rss_gibs:
        add("tpcRssGbMin", f"{min(rss_gibs):.1f}")
        add("tpcRssGbMax", f"{max(rss_gibs):.1f}")

    # Multi-worker offline preprocessing scaling
    thr_map = {int(r["workers"]): r for r in thr_rows}
    base_rate = float(thr_map[1]["att_per_sec_prep"]) if 1 in thr_map else None
    for w, wtag in WORKER_TAGS:
        tr = thr_map.get(w)
        if tr:
            rate = float(tr["att_per_sec_prep"])
            add(f"tpcScale{wtag}Ms", f"{round(float(tr['ms_per_att_amortised'])):,}")
            add(f"tpcScale{wtag}Rate", f"{rate:.2f}")
            if base_rate and base_rate > 0:
                add(f"tpcScale{wtag}Spd", f"{rate / base_rate:.2f}")

    # Two-party total online traffic per attempt and ratio vs Triptych total
    for lv, tag in LEVEL_TAGS:
        our_tot = 2 * EXACT_ONLINE_PAYLOAD[lv][3]
        add(f"tpcOnlineTotalBytes{tag}", f"{our_tot:,}")
        tr_onl = trip_map.get((lv, 40, "reported", "model")) or trip_map.get(
            (lv, 64, "reported", "model")
        )
        if tr_onl:
            t_tot = (
                int(tr_onl["online_total_bytes"])
                if tr_onl.get("online_total_bytes")
                else int(tr_onl["online_p1_bytes"]) + int(tr_onl["online_p2_bytes"])
            )
            add(f"tpcOnlineTotalRatio{tag}", f"{t_tot / our_tot:.1f}")

    # Per-signature totals: two-party online KB and s = 64 offline MB (K = 1 and parallel K)
    for lv, tag in LEVEL_TAGS:
        kpar = DEFAULT_PAR_K[lv]
        r1 = wan_map.get((lv, "lan", 1, "dealer")) or onl_map.get((lv, "lan", 1, "dealer"))
        rp = (
            wan_map.get((lv, "lan", kpar, "dealer"))
            or onl_map.get((lv, "lan", kpar, "dealer"))
            or e2e_map.get((lv, "lan", kpar, "real"))
        )
        r64 = off_map.get((lv, 64))
        for ktag, rec in (("KOne", r1), ("KPar", rp)):
            if not rec:
                continue
            sig_onl_b = float(rec.get("online_bytes_per_sig_mean") or 0.0)
            if sig_onl_b <= 0.0:
                sig_onl_b = float(rec["attempts_mean"]) * (2 * EXACT_ONLINE_PAYLOAD[lv][3])
            add(f"tpcSigOnlineKB{ktag}{tag}", f"{sig_onl_b / 1e3:.1f}")
            if r64:
                sig_off_mb = float(rec["attempts_mean"]) * (float(r64["total_bytes"]) / 1e6)
                add(f"tpcSigOfflineMb{ktag}{tag}", f"{sig_off_mb:.1f}")

    # Triptych sequential per-signature offline MB (s = 64 all-in, matched COT rate)
    for lv, tag in LEVEL_TAGS:
        tr_all = trip_map.get((lv, 64, "allin", "measured")) or trip_map.get(
            (lv, 64, "allin", "model")
        )
        if tr_all:
            exp_att = (
                float(tr_all["expected_attempts"])
                if tr_all.get("expected_attempts")
                else TRIPTYCH_EXPECTED_ATTEMPTS[lv]
            )
            t_mb = (
                float(tr_all["offline_total_bytes"]) / 1e6
                if tr_all.get("offline_total_bytes")
                else float(tr_all["offline_total_mb"])
            )
            add(f"tpcTripSigOfflineMb{tag}", f"{exp_att * t_mb:.1f}")

    # Real-deployment metrics (real VM WAN, emulated VM WAN-50, and real phones)
    if real_data:
        wan = real_data.get("wan_x86", {})
        wan_meta = wan.get("meta", {})
        if wan_meta.get("rtt_min_ms"):
            add("tpcRealWanRttMin", f"{float(wan_meta['rtt_min_ms']):.1f}")
        if wan_meta.get("rtt_avg_ms"):
            add("tpcRealWanRttAvg", f"{float(wan_meta['rtt_avg_ms']):.1f}")

        wan_verified_tot = 0
        for lv, tag in LEVEL_TAGS:
            rp = wan.get("sign_par", {}).get(lv)
            if rp:
                add(f"tpcRealWanInitMed{tag}", f"{rp['init_med_ms']:.1f}")
                add(f"tpcRealWanRespMed{tag}", f"{rp['resp_med_ms']:.1f}")
                add(f"tpcRealWanMeanMed{tag}", f"{rp['mean_med_ms']:.1f}")
                add(f"tpcRealWanAttMed{tag}", f"{round(rp['att_med']):,}")
                add(f"tpcRealWanVerified{tag}", f"{rp['verified']:,}")
                wan_verified_tot += rp["verified"]
            r1 = wan.get("sign_k1", {}).get(lv)
            if r1:
                add(f"tpcRealWanKOneInitMed{tag}", f"{r1['init_med_ms']:.1f}")
                add(f"tpcRealWanKOneRespMed{tag}", f"{r1['resp_med_ms']:.1f}")
                add(f"tpcRealWanKOneMeanMed{tag}", f"{r1['mean_med_ms']:.1f}")
                add(f"tpcRealWanKOneAttMed{tag}", f"{round(r1['att_med']):,}")
                add(f"tpcRealWanKOneVerified{tag}", f"{r1['verified']:,}")
                wan_verified_tot += r1["verified"]
            ep = wan.get("emu_sign_par", {}).get(lv)
            if ep:
                add(f"tpcRealEmuMed{tag}", f"{ep['med_ms']:.1f}")
                add(f"tpcRealEmuAttMed{tag}", f"{round(ep['att_med']):,}")
                add(f"tpcRealEmuVerified{tag}", f"{ep['verified']:,}")
            e1 = wan.get("emu_sign_k1", {}).get(lv)
            if e1:
                add(f"tpcRealEmuKOneMed{tag}", f"{e1['med_ms']:.1f}")
            wo = wan.get("offline", {}).get(lv)
            if wo:
                add(f"tpcRealWanOffWallMs{tag}", f"{wo['wall_ms']:,.1f}")
                add(f"tpcRealWanOffSec{tag}", f"{wo['wall_ms'] / 1000.0:.2f}")
                add(f"tpcRealWanOffCpuMs{tag}", f"{wo['cpu_ms']:,.1f}")
                add(f"tpcRealWanOffCpuSec{tag}", f"{wo['cpu_ms'] / 1000.0:.2f}")
                add(f"tpcRealWanKgSec{tag}", f"{wo['keygen_s']:.1f}")
                add(f"tpcRealWanOffRssMb{tag}", f"{round(max(wo['rss_mb'], wo['server_rss_mb'])):,}")
                add(f"tpcRealWanOffBytes{tag}", f"{round(wo['bytes_per_att']):,}")
                add(f"tpcRealWanOffMb{tag}", f"{wo['bytes_per_att'] / 1e6:.2f}")
            eo = wan.get("emu_offline", {}).get(lv)
            if eo:
                add(f"tpcRealEmuOffWallMs{tag}", f"{eo['wall_ms']:,.1f}")
                add(f"tpcRealEmuOffSec{tag}", f"{eo['wall_ms'] / 1000.0:.2f}")
                add(f"tpcRealEmuKgSec{tag}", f"{eo['keygen_s']:.1f}")

        phone_verified_tot = 0
        # Cross-phone extremes for prose ranges, independent of which phone is faster.
        phone_init_meds: list[float] = []
        phone_off_cpu_s: list[float] = []
        for pkey, ptag in (("phone_pixel8a", "PixelEightA"), ("phone_pixel6pro", "PixelSixPro")):
            pdata = real_data.get(pkey, {})
            pmeta = pdata.get("meta", {})
            if pmeta.get("rtt_min_ms"):
                add(f"tpcReal{ptag}RttMin", f"{float(pmeta['rtt_min_ms']):.1f}")
            if pmeta.get("rtt_avg_ms"):
                add(f"tpcReal{ptag}RttAvg", f"{float(pmeta['rtt_avg_ms']):.1f}")
            for lv, tag in LEVEL_TAGS:
                rp = pdata.get("sign_par", {}).get(lv)
                if rp:
                    add(f"tpcReal{ptag}InitMed{tag}", f"{rp['init_med_ms']:.1f}")
                    add(f"tpcReal{ptag}RespMed{tag}", f"{rp['resp_med_ms']:.1f}")
                    add(f"tpcReal{ptag}MeanMed{tag}", f"{rp['mean_med_ms']:.1f}")
                    add(f"tpcReal{ptag}AttMed{tag}", f"{round(rp['att_med']):,}")
                    add(f"tpcReal{ptag}Verified{tag}", f"{rp['verified']:,}")
                    phone_verified_tot += rp["verified"]
                    phone_init_meds.append(round(rp["init_med_ms"], 1))
                po = pdata.get("offline", {}).get(lv)
                if po:
                    add(f"tpcReal{ptag}OffWallMs{tag}", f"{po['wall_ms']:,.1f}")
                    add(f"tpcReal{ptag}OffSec{tag}", f"{po['wall_ms'] / 1000.0:.2f}")
                    add(f"tpcReal{ptag}OffCpuMs{tag}", f"{po['cpu_ms']:,.1f}")
                    add(f"tpcReal{ptag}OffCpuSec{tag}", f"{po['cpu_ms'] / 1000.0:.2f}")
                    add(f"tpcReal{ptag}KgSec{tag}", f"{po['keygen_s']:.1f}")
                    add(f"tpcReal{ptag}OffRssMb{tag}", f"{round(po['rss_mb']):,}")
                    add(f"tpcReal{ptag}OffBytes{tag}", f"{round(po['bytes_per_att']):,}")
                    add(f"tpcReal{ptag}OffMb{tag}", f"{po['bytes_per_att'] / 1e6:.2f}")
                    if lv == 44:
                        phone_off_cpu_s.append(round(po["cpu_ms"] / 1000.0, 2))

        if phone_init_meds:
            add("tpcRealPhoneInitMedLo", f"{min(phone_init_meds):.1f}")
            add("tpcRealPhoneInitMedHi", f"{max(phone_init_meds):.1f}")
        if phone_off_cpu_s:
            add("tpcRealPhoneOffCpuSecLo", f"{min(phone_off_cpu_s):.2f}")
            add("tpcRealPhoneOffCpuSecHi", f"{max(phone_off_cpu_s):.2f}")

        if wan_verified_tot > 0:
            add("tpcRealWanTotalVerified", f"{wan_verified_tot:,}")
        if phone_verified_tot > 0:
            add("tpcRealPhoneTotalVerified", f"{phone_verified_tot:,}")
        if wan_verified_tot + phone_verified_tot > 0:
            add("tpcRealTotalVerified", f"{wan_verified_tot + phone_verified_tot:,}")

    # Break-even edaBit prices (matched 0.2 b/COT) and baseline all-in edaBit price
    be_s64_emitted = False
    for lv, tag in LEVEL_TAGS:
        be64 = _resolve_break_even_edabit_bytes(lv, 64, off_map, trip_map)
        if be64 is not None:
            add(f"tpcBreakEvenEdabit{tag}", f"{round(be64):,}")
            be_s64_emitted = True
    for lv, tag in LEVEL_TAGS:
        be40 = _resolve_break_even_edabit_bytes(lv, 40, off_map, trip_map)
        if be40 is not None:
            add(f"tpcBreakEvenEdabitSForty{tag}", f"{round(be40):,}")
    if be_s64_emitted or (44, 64, "allin", "model") in trip_map:
        cm = _load_triptych_cost_model()
        if cm is not None:
            b64 = cm.derive_bucket_size(64).bucket_size
            eb_price = cm.edabit_bytes(44, 64, b64, cm.DEFAULT_COT_BITS)
            add("tpcEdabitPriceAllIn", f"{round(eb_price):,}")
            # Per-level edaBit count, unit price and total charged to
            # Triptych's all-in offline cost at s = 64.
            for lv, tag in LEVEL_TAGS:
                if lv not in cm.LEVELS:
                    continue
                off = cm.compute_cost(lv, 64, charge_edabits=True)["offline"]
                add(f"tpcTripEdabitCount{tag}", f"{round(off['edabit_count']):,}")
                add(f"tpcTripEdabitPrice{tag}", f"{round(off['edabit_unit_bytes']):,}")
                add(f"tpcTripEdabitMb{tag}", f"{off['edabits_bytes'] / 1e6:.2f}")

    macros.extend(_level_range_macros(macros))

    with open(out_path, "w", encoding="utf-8") as fp:
        fp.write("% Auto-generated evaluation numbers\n")
        for name, val in macros:
            fp.write(f"\\newcommand{{\\{name}}}{{{val}}}\n")


def write_standalone_paper_results(
    results_dir: str,
    mode: str,
    numbers_filename: str = "numbers.tex",
    has_real: bool = False,
) -> None:
    out_path = os.path.join(results_dir, "paper-results.tex")
    real_input = "\\input{tex/tab5_real.tex}\n" if has_real else ""
    with open(out_path, "w", encoding="utf-8") as fp:
        fp.write(
            f"""\\documentclass[10pt]{{article}}
\\usepackage[margin=0.75in]{{geometry}}
\\usepackage{{booktabs}}
\\usepackage{{xcolor}}
\\usepackage{{tabularray}}
\\UseTblrLibrary{{booktabs}}
\\usepackage{{pgfplots}}
\\pgfplotsset{{compat=1.18}}
\\usepackage{{hyperref}}

\\title{{Two-Party ML-DSA Signing: Reproduced Evaluation Tables}}
\\author{{Waltz Artifact (mode: {tex_escape(mode)})}}
\\date{{}}

\\begin{{document}}
\\maketitle

\\input{{tex/{numbers_filename}}}

\\section*{{Overview}}
This standalone report aggregates the CSV outputs produced by \\texttt{{repro/run\\_all.sh --{tex_escape(mode)}}}.
Triptych numbers are recomputed from its published formulas at both its assumed 0.2 bits/COT and the measured Ferret COT cost.
Trilithium, Mithril, and Pebble rows are quoted from their papers and typeset in grey.
Entries marked ``n.r.'' correspond to parameter sets or network profiles omitted in quick mode.

\\input{{tex/tab1_comparison.tex}}
\\input{{tex/tab2_online_offline.tex}}
\\input{{tex/tab3_cpu.tex}}
\\input{{tex/tab6_scaling.tex}}
\\input{{tex/tab4_wan.tex}}
{real_input}\\input{{tex/fig_wan_latency.tex}}

\\end{{document}}
"""
        )


def main() -> int:
    ap = argparse.ArgumentParser(
        description=(
            "Generate LaTeX tables, figure data, and evaluation macro definitions "
            "from benchmark CSVs."
        )
    )
    ap.add_argument(
        "--results-dir",
        required=True,
        help="Run directory containing csv/ (and receiving tex/ and paper-results.tex when --out-dir is omitted).",
    )
    ap.add_argument("--quoted", required=True, help="Path to baselines/quoted.csv.")
    ap.add_argument("--mode", default="quick", help="Run mode label (smoke, quick, full).")
    ap.add_argument(
        "--out-dir",
        default=None,
        help="Output directory for generated .tex and .dat files (default: <results-dir>/tex; leaves --results-dir untouched).",
    )
    ap.add_argument(
        "--macro-suffix",
        default="",
        help="ASCII letter suffix appended to every emitted \\newcommand macro name (e.g. Arm).",
    )
    ap.add_argument(
        "--numbers-filename",
        default="numbers.tex",
        help="Filename for the generated macro definitions inside the output directory (default: numbers.tex).",
    )
    ap.add_argument(
        "--numbers-only",
        action="store_true",
        help="Emit only the macro definitions file and skip tables, figure data, and standalone report.",
    )
    ap.add_argument(
        "--arch-label",
        default=None,
        help="Architecture label for table captions and headers (default: auto-detected from <results-dir>/env.txt, e.g. x86 or ARM).",
    )
    ap.add_argument(
        "--secondary-results-dir",
        default=None,
        help="Optional second run directory containing csv/ whose WAN median and p95 latencies are added as comparison columns in tab4_wan.tex.",
    )
    ap.add_argument(
        "--secondary-arch-label",
        default=None,
        help="Architecture label for --secondary-results-dir columns in tab4_wan.tex (default: auto-detected from its env.txt).",
    )
    ap.add_argument(
        "--real-dir",
        default=None,
        help=(
            "Optional directory with real-deployment CSV subdirectories "
            "(wan_x86, phone_pixel8a, phone_pixel6pro); defaults to "
            "repro/expected/real when present (pass '' to disable)."
        ),
    )
    args = ap.parse_args()

    if args.macro_suffix and (not args.macro_suffix.isascii() or not args.macro_suffix.isalpha()):
        ap.error("--macro-suffix must contain only ASCII letters (e.g. Arm).")

    csv_dir = os.path.join(args.results_dir, "csv")
    tex_dir = args.out_dir if args.out_dir is not None else os.path.join(args.results_dir, "tex")
    os.makedirs(tex_dir, exist_ok=True)

    fips_rows = read_csv_rows(os.path.join(csv_dir, "fips.csv"))
    e2e_rows = read_csv_rows(os.path.join(csv_dir, "sign_e2e_summary.csv"))
    onl_rows = read_csv_rows(os.path.join(csv_dir, "online_bytes.csv"))
    off_rows = read_csv_rows(os.path.join(csv_dir, "offline.csv"))
    off_b13_rows = read_csv_rows(os.path.join(csv_dir, "offline_b13.csv"))
    thr_rows = read_csv_rows(os.path.join(csv_dir, "offline_threads.csv"))
    trip_rows = read_csv_rows(os.path.join(csv_dir, "triptych_model.csv"))
    wan_rows = read_csv_rows(os.path.join(csv_dir, "wan.csv"))
    ver_rows = read_csv_rows(os.path.join(csv_dir, "verify.csv"))
    quoted_rows = read_csv_rows(args.quoted)

    off_map = index_offline(off_rows)
    off_b13_map = index_offline(off_b13_rows)
    trip_map = index_triptych(trip_rows)
    fips_map = index_fips(fips_rows)
    onl_map = index_summary_by_key(onl_rows)
    e2e_map = index_summary_by_key(e2e_rows)
    wan_map = index_summary_by_key(wan_rows)

    arch_label = args.arch_label if args.arch_label is not None else detect_arch_label(args.results_dir)

    sec_wan_map: dict[tuple[int, str, int, str], dict[str, str]] | None = None
    sec_e2e_map: dict[tuple[int, str, int, str], dict[str, str]] | None = None
    sec_arch_label = ""
    if args.secondary_results_dir is not None:
        sec_csv_dir = os.path.join(args.secondary_results_dir, "csv")
        sec_wan_map = index_summary_by_key(read_csv_rows(os.path.join(sec_csv_dir, "wan.csv")))
        sec_e2e_map = index_summary_by_key(read_csv_rows(os.path.join(sec_csv_dir, "sign_e2e_summary.csv")))
        sec_arch_label = (
            args.secondary_arch_label
            if args.secondary_arch_label is not None
            else detect_arch_label(args.secondary_results_dir)
        )

    if args.real_dir is None:
        default_real = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "expected", "real"
        )
        real_dir = default_real if os.path.isdir(default_real) else None
    elif args.real_dir == "":
        real_dir = None
    else:
        if not os.path.isdir(args.real_dir):
            ap.error(f"--real-dir directory does not exist: {args.real_dir}")
        real_dir = args.real_dir
    real_data = load_real_deployments(real_dir) if real_dir is not None else None

    numbers_path = os.path.join(tex_dir, args.numbers_filename)
    write_numbers_tex(
        numbers_path,
        off_rows,
        off_map,
        trip_map,
        fips_rows,
        fips_map,
        onl_rows,
        onl_map,
        wan_rows,
        wan_map,
        e2e_rows,
        e2e_map,
        thr_rows,
        ver_rows,
        macro_suffix=args.macro_suffix,
        real_data=real_data,
        abl_rows=read_csv_rows(os.path.join(args.results_dir, "csv", "ablations.csv")),
        storage=storage_by_level(off_map, real_dir),
        quoted_rows=quoted_rows,
        off_b13_map=off_b13_map,
    )

    if args.numbers_only:
        print(f"Generated LaTeX macros in {numbers_path}")
        return 0

    with open(os.path.join(tex_dir, "tab1_comparison.tex"), "w", encoding="utf-8") as fp:
        fp.write(build_tab1_comparison(off_map, trip_map, quoted_rows))

    with open(os.path.join(tex_dir, "tab2_online_offline.tex"), "w", encoding="utf-8") as fp:
        fp.write(build_tab2_online_offline(onl_map, e2e_map, off_map, trip_map))

    # LAN latency comes from the WAN-suite run everywhere (CPU table, WAN table
    # and text macros), so all LAN medians share one measurement.
    lan_map = dict(onl_map)
    lan_map.update({k: v for k, v in wan_map.items() if k[1] == "lan"})
    cpu_tex, scaling_tex = build_tab3_cpu(
        fips_map, lan_map, e2e_map, off_map, thr_rows, arch_label=arch_label,
        storage=storage_by_level(off_map, real_dir),
    )
    with open(os.path.join(tex_dir, "tab3_cpu.tex"), "w", encoding="utf-8") as fp:
        fp.write(cpu_tex)
    with open(os.path.join(tex_dir, "tab6_scaling.tex"), "w", encoding="utf-8") as fp:
        fp.write(scaling_tex)

    wan_tex, fig_points = build_tab4_wan(
        wan_rows,
        e2e_rows,
        wan_map,
        e2e_map,
        arch_label=arch_label,
        sec_wan_map=sec_wan_map,
        sec_e2e_map=sec_e2e_map,
        sec_arch_label=sec_arch_label,
    )
    with open(os.path.join(tex_dir, "tab4_wan.tex"), "w", encoding="utf-8") as fp:
        fp.write(wan_tex)

    if real_data is not None:
        with open(os.path.join(tex_dir, "tab5_real.tex"), "w", encoding="utf-8") as fp:
            fp.write(build_tab5_real(real_data))

    write_figure_files(tex_dir, fig_points, off_map, trip_map)
    if args.out_dir is None:
        write_standalone_paper_results(
            args.results_dir,
            args.mode,
            args.numbers_filename,
            has_real=(real_data is not None),
        )
        print(
            f"Generated LaTeX tables and figure data in {tex_dir} and "
            f"{os.path.join(args.results_dir, 'paper-results.tex')}"
        )
    else:
        print(f"Generated LaTeX tables, macros, and figure data in {tex_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
