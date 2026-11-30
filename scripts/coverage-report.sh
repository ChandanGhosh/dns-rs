#!/usr/bin/env bash
set -euo pipefail

coverage_dir="${COVERAGE_DIR:-coverage-html}"
html_dir="${coverage_dir}/html"

cargo llvm-cov --workspace --all-features --no-report
cargo llvm-cov report --html --output-dir "$coverage_dir"

summary="$(cargo llvm-cov report --summary-only)"
coverage="$(printf '%s\n' "$summary" | awk '/^TOTAL[[:space:]]/ {
    gsub(/%/, "", $10)
    print $10
    exit
}')"

if [[ -z "$coverage" ]]; then
    printf 'error: could not read total line coverage from cargo llvm-cov\n' >&2
    exit 1
fi

color="$(awk -v value="$coverage" 'BEGIN {
    if (value >= 90) print "4c1"
    else if (value >= 80) print "97ca00"
    else if (value >= 70) print "dfb317"
    else if (value >= 60) print "fe7d37"
    else print "e05d44"
}')"

mkdir -p "$html_dir"
cat > "${html_dir}/coverage-badge.svg" <<EOF
<svg xmlns="http://www.w3.org/2000/svg" width="116" height="20"
     role="img" aria-label="coverage: ${coverage}%">
  <title>coverage: ${coverage}%</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="116" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="69" height="20" fill="#555"/>
    <rect x="69" width="47" fill="#${color}"/>
    <rect width="116" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle"
     font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">
    <text x="34.5" y="14">coverage</text>
    <text x="92" y="14">${coverage}%</text>
  </g>
</svg>
EOF

printf 'line coverage: %s%%\n' "$coverage"

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    printf '### Coverage\n\nLine coverage: %s%%\n' "$coverage" >> "$GITHUB_STEP_SUMMARY"
fi
