#!/usr/bin/env python3
"""Check reproduced CSV outputs against claim thresholds and tolerance classes.

Writes results/check_report.md. Uses Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys


def read_csv(path: str) -> list[dict[str, str]]:
    if not os.path.isfile(path):
        return []
    with open(path, newline="", encoding="utf-8") as fp:
        return list(csv.DictReader(fp))


def main() -> int:
    ap = argparse.ArgumentParser(description="Check reproduced benchmark results.")
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--mode", default="quick")
    args = ap.parse_args()

    with open(args.manifest, encoding="utf-8") as fp:
        manifest = json.load(fp)

    csv_dir = os.path.join(args.results_dir, "csv")
    verify_rows = read_csv(os.path.join(csv_dir, "verify.csv"))
    e2e_rows = [r for r in read_csv(os.path.join(csv_dir, "sign_e2e_summary.csv")) if r.get("kind") == "tpc"]
    onl_rows = [r for r in read_csv(os.path.join(csv_dir, "online_bytes.csv")) if r.get("kind") == "tpc"]
    off_rows = read_csv(os.path.join(csv_dir, "offline.csv"))
    trip_rows = read_csv(os.path.join(csv_dir, "triptych_model.csv"))
    wan_rows = [r for r in read_csv(os.path.join(csv_dir, "wan.csv")) if r.get("kind") == "tpc"]

    checks: list[tuple[str, str, str, str, str]] = []
    # (id, class, observed, expected, status)

    # 1. Exact online rounds & per-party payload bytes
    exact_onl = manifest.get("expected_exact", {}).get("online_payload_bytes_per_party_att", {})
    all_sign = onl_rows + e2e_rows
    for lv_str, exp in exact_onl.items():
        lv = int(lv_str)
        rec = next((r for r in all_sign if int(r["level"]) == lv), None)
        if rec is None:
            checks.append((f"C1_online_bytes_{lv}", "E", "n.r.", f"<= {exp['total']} B (exact)", "SKIP"))
            continue
        # Framed per-attempt bytes include 37 + 4*K header overhead per round.
        # Round 1 runs on every attempt; R2/R3 run on attempts passing the R1 ct0 check.
        p0_r1 = float(rec["p0_r1_per_att"])
        p0_sum = p0_r1 + float(rec["p0_r2_per_att"]) + float(rec["p0_r3_per_att"])
        K = int(rec["K"])
        hdr_one_round = 37.0 / K + 4.0
        r1_payload = round(p0_r1 - hdr_one_round)
        est_payload = round(p0_sum - 3.0 * hdr_one_round)
        ok = (r1_payload == exp["r1"]) and (est_payload <= exp["total"]) and (est_payload >= int(0.95 * exp["total"]))
        checks.append((
            f"C1_online_bytes_{lv}",
            "E",
            f"R1={r1_payload} B, total={est_payload} B/party/att (framed {p0_sum:.1f})",
            f"R1={exp['r1']} B, <= {exp['total']} B/party/att",
            "PASS" if ok else "FAIL",
        ))

    # 2. Verification acceptance (C2)
    total_sigs = 0
    total_acc = 0
    any_fail = False
    for r in verify_rows:
        if r["status"] != "PASS":
            any_fail = True
        total_sigs += int(r["signatures"])
        total_acc += int(r["accepted"])
    for r in e2e_rows + onl_rows + wan_rows:
        total_sigs += int(r["M"])
        total_acc += int(r["verified_count"])
    if total_sigs > 0 or verify_rows:
        ok = (not any_fail) and (total_acc == total_sigs)
        checks.append((
            "C2_verify_and_tests",
            "E",
            f"{total_acc}/{total_sigs} sigs accepted; {len(verify_rows)} test suites",
            "100% accepted & PASS",
            "PASS" if ok else "FAIL",
        ))
    else:
        checks.append(("C2_verify_and_tests", "E", "n.r.", "100% accepted & PASS", "SKIP"))

    # 3. Offline traffic vs Triptych all-in at s = 64 (C3)
    for lv in (44, 65, 87):
        ofr = next((r for r in off_rows if int(r["level"]) == lv and int(r["s"]) == 64), None)
        tr_meas = next(
            (r for r in trip_rows if int(r["level"]) == lv and int(r["s"]) == 64 and r["scope"] == "allin" and r["cot_mode"] == "measured"),
            None,
        )
        tr_mod = next(
            (r for r in trip_rows if int(r["level"]) == lv and int(r["s"]) == 64 and r["scope"] == "allin" and r["cot_mode"] == "model"),
            None,
        )
        if ofr is None or (tr_meas is None and tr_mod is None):
            checks.append((f"C3_offline_s64_{lv}", "D", "n.r.", "< Triptych all-in", "SKIP"))
            continue
        our_meas_mb = float(ofr["total_bytes"]) / 1e6
        our_pric_mb = float(ofr["priced_bytes"]) / 1e6
        if tr_meas is not None:
            t_mb = float(tr_meas["offline_total_mb"])
            ok = our_meas_mb < t_mb
            checks.append((
                f"C3_offline_s64_{lv}",
                "D",
                f"{our_meas_mb:.2f} MB (priced {our_pric_mb:.2f} MB)",
                f"< {t_mb:.2f} MB (Triptych all-in @ meas COT)",
                "PASS" if ok else "FAIL",
            ))
        else:
            t_mb = float(tr_mod["offline_total_mb"])
            ok = our_pric_mb < t_mb
            checks.append((
                f"C3_offline_s64_{lv}",
                "D",
                f"{our_pric_mb:.2f} MB (model-priced)",
                f"< {t_mb:.2f} MB (Triptych all-in @ 0.2 b/COT)",
                "PASS" if ok else "FAIL",
            ))

    # 4. WAN 50ms latency <= 500 ms (C4)
    w44 = next(
        (r for r in wan_rows if int(r["level"]) == 44 and r["profile"] == "wan50" and int(r["K"]) == 4),
        None,
    ) or next(
        (r for r in e2e_rows if int(r["level"]) == 44 and r["profile"] == "wan50"),
        None,
    )
    if w44 is not None:
        med = float(w44["online_ms_median"])
        ok = med <= 500.0
        checks.append((
            "C4_wan50_latency_44",
            "P",
            f"{med:.2f} ms median (K={w44['K']}, M={w44['M']})",
            "<= 500.0 ms",
            "PASS" if ok else "FAIL",
        ))
    else:
        checks.append(("C4_wan50_latency_44", "P", "n.r.", "<= 500.0 ms", "SKIP"))

    report_path = os.path.join(args.results_dir, "check_report.md")
    fails = sum(1 for c in checks if c[4] == "FAIL")
    passes = sum(1 for c in checks if c[4] == "PASS")
    skips = sum(1 for c in checks if c[4] == "SKIP")

    with open(report_path, "w", encoding="utf-8") as fp:
        fp.write(f"# Reproduction Check Report (mode: {args.mode})\n\n")
        fp.write(f"Summary: **{passes} PASS**, **{fails} FAIL**, **{skips} SKIP (not run in this mode)**.\n\n")
        fp.write("| Check | Class | Observed | Expected | Status |\n")
        fp.write("| --- | :---: | --- | --- | :---: |\n")
        for cid, cls, obs, exp, st in checks:
            fp.write(f"| `{cid}` | {cls} | {obs} | {exp} | **{st}** |\n")

    return 1 if fails > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
