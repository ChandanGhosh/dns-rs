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
    if (value >= 90) print "1a7f37"
    else if (value >= 80) print "238636"
    else if (value >= 70) print "9a6700"
    else if (value >= 60) print "bc4c00"
    else print "cf222e"
}')"

mkdir -p "$html_dir"
cat > "${html_dir}/coverage-badge.svg" <<EOF
<svg xmlns="http://www.w3.org/2000/svg" width="132" height="20"
     role="img" aria-label="coverage: ${coverage}%">
  <title>coverage: ${coverage}%</title>
  <clipPath id="r"><rect width="132" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="72" height="20" fill="#555"/>
    <rect x="72" width="60" height="20" fill="#${color}"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,DejaVu Sans,sans-serif"
     font-size="12" font-weight="600">
    <text x="36" y="15">coverage</text>
    <text x="102" y="15">${coverage}%</text>
  </g>
</svg>
EOF

printf 'line coverage: %s%%\n' "$coverage"

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    printf '### Coverage\n\nLine coverage: %s%%\n' "$coverage" >> "$GITHUB_STEP_SUMMARY"
fi
