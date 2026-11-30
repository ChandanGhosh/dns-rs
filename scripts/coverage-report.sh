#!/usr/bin/env bash
set -euo pipefail

coverage_dir="${COVERAGE_DIR:-coverage-html}"
html_dir="${coverage_dir}/html"
toolchain="${COVERAGE_TOOLCHAIN:-nightly}"
minimum="${COVERAGE_MIN:-90}"

cargo "+${toolchain}" llvm-cov --workspace --all-features --no-report --branch
cargo "+${toolchain}" llvm-cov report --html --output-dir "$coverage_dir"

summary="$(cargo "+${toolchain}" llvm-cov report --summary-only)"
totals="$(printf '%s\n' "$summary" | awk '/^TOTAL[[:space:]]/ {
    gsub(/%/, "", $4)
    gsub(/%/, "", $7)
    gsub(/%/, "", $10)
    gsub(/%/, "", $13)
    print $4, $7, $10, $13, $11
    exit
}')"

if [[ -z "$totals" ]]; then
    printf 'error: could not read total coverage from cargo llvm-cov\n' >&2
    exit 1
fi

read -r regions functions lines branches branch_count <<< "$totals"
for value in "$regions" "$functions" "$lines" "$branches"; do
    if [[ -z "$value" ]]; then
        printf 'error: incomplete coverage totals: %s\n' "$totals" >&2
        exit 1
    fi
done
if [[ "$branch_count" == "0" ]]; then
    printf 'error: branch coverage is not instrumented; use nightly rustc for this job\n' >&2
    exit 1
fi

badge_value="$(awk -v r="$regions" -v f="$functions" -v l="$lines" -v b="$branches" 'BEGIN {
    value = r
    if (f < value) value = f
    if (l < value) value = l
    if (b < value) value = b
    printf "%.2f", value
}')"

color="$(awk -v value="$badge_value" 'BEGIN {
    if (value >= 90) print "1a7f37"
    else if (value >= 80) print "238636"
    else if (value >= 70) print "9a6700"
    else if (value >= 60) print "bc4c00"
    else print "cf222e"
}')"

mkdir -p "$html_dir"
cat > "${html_dir}/coverage-badge.svg" <<EOF
<svg xmlns="http://www.w3.org/2000/svg" width="132" height="20"
     role="img" aria-label="coverage: ${badge_value}%">
  <title>coverage: ${badge_value}%</title>
  <clipPath id="r"><rect width="132" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="72" height="20" fill="#555"/>
    <rect x="72" width="60" height="20" fill="#${color}"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,DejaVu Sans,sans-serif"
     font-size="12" font-weight="600">
    <text x="36" y="15">coverage</text>
    <text x="102" y="15">${badge_value}%</text>
  </g>
</svg>
EOF

printf 'regions: %s%%\nfunctions: %s%%\nlines: %s%%\nbranches: %s%%\n' \
    "$regions" "$functions" "$lines" "$branches"

statuses=()
for value in "$regions" "$functions" "$lines" "$branches"; do
    if awk -v value="$value" -v minimum="$minimum" 'BEGIN { exit !(value >= minimum) }'; then
        statuses+=("PASS")
    else
        statuses+=("FAIL")
    fi
done

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
        printf '### Coverage\n\n'
        printf '| Metric | Coverage | Minimum | Status |\n'
        printf '| --- | ---: | ---: | --- |\n'
        printf '| Regions | %s%% | %s%% | %s |\n' "$regions" "$minimum" "${statuses[0]}"
        printf '| Functions | %s%% | %s%% | %s |\n' "$functions" "$minimum" "${statuses[1]}"
        printf '| Lines | %s%% | %s%% | %s |\n' "$lines" "$minimum" "${statuses[2]}"
        printf '| Branches | %s%% | %s%% | %s |\n' "$branches" "$minimum" "${statuses[3]}"
    } >> "$GITHUB_STEP_SUMMARY"
fi

if [[ "${statuses[0]}" == "FAIL" || "${statuses[1]}" == "FAIL" \
    || "${statuses[2]}" == "FAIL" || "${statuses[3]}" == "FAIL" ]]; then
    printf '::error::coverage below %s%% (regions %s%%, functions %s%%, lines %s%%, branches %s%%)\n' \
        "$minimum" "$regions" "$functions" "$lines" "$branches" >&2
    exit 1
fi
