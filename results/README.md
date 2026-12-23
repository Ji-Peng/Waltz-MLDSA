# Generated Results

This directory holds outputs produced by `repro/run_all.sh`:

- `env.txt`: hardware, OS, compiler, and binary digest report (no host or user identifiers).
- `csv/`: aggregated benchmark CSV files.
- `raw/`: per-experiment raw logs and per-signature CSV rows.
- `tex/`: generated LaTeX tables (`talltblr`), pgfplots `.dat` files, and number macros.
- `paper-results.tex` / `paper-results.pdf`: standalone compiled report of all core tables and figures.
- `check_report.md`: automated PASS/FAIL check against claim thresholds and tolerance classes.

All files except this `README.md` are ignored by git.
