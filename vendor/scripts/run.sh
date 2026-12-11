#!/usr/bin/env bash
# CxDAST / DAST scan JSON -> Thai VA report (.docx + .pdf)
#   run.sh scan.json [outdir] [--style ncsa|aeon] [--consent-date "..."] [--scan-from "..."] [--scan-to "..."] [--evidence f.json]
#   legacy: run.sh scan.json outdir evidence.json   (aeon style)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ $# -eq 1 ]; then eval "set -- $1"; fi   # run_skill passes the whole arg string as one word (quotes preserved)

JSON="${1:?usage: run.sh scan.json [outdir] [--style ncsa|aeon] ...}"; shift
OUT="$(dirname "$JSON")/va_report"
if [ $# -gt 0 ] && [[ "$1" != --* ]]; then OUT="$1"; shift; fi

STYLE="ncsa"; EXTRA=(); LEGACY_EV=""
while [ $# -gt 0 ]; do
  case "$1" in
    --style) STYLE="$2"; shift 2;;
    --*) EXTRA+=("$1" "$2"); shift 2;;
    *) LEGACY_EV="$1"; shift;;
  esac
done

if [ "$STYLE" = "aeon" ]; then
  if [ -n "$LEGACY_EV" ] && [ -f "$LEGACY_EV" ]; then python3 "$HERE/make_report.py" "$JSON" "$OUT" "$LEGACY_EV"
  else python3 "$HERE/make_report.py" "$JSON" "$OUT"; fi
else
  python3 "$HERE/make_ncsa_report.py" "$JSON" "$OUT" ${EXTRA[@]+"${EXTRA[@]}"}
fi
