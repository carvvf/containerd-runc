#!/usr/bin/env bash
set -euo pipefail

TRIVY_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Local and CI scans follow the newest patch release of this Trivy minor series
# published as an aquasec/trivy image, so scanner and vulnerability-matching
# fixes arrive without a repository change. Trivy is still 0.x: a new minor
# series can change flags and results, so moving to it is a deliberate edit
# here. Versions are read from the Docker Hub tags of the image the scans pull,
# so a resolved version always has a pullable scanner image.
#
# Prints the resolved version without a "v" prefix (for example 0.76.1).
# --series prints the minor series and --floor the lowest accepted patch
# release instead. TRIVY_VERSION selects an explicit release, which must belong
# to the series, be at or above the floor, and be published on Docker Hub.
TRIVY_SERIES='0.77'
# 0.76.1 is built with Go 1.27.3, which fixes CVE-2026-111943 in the scanner.
TRIVY_FLOOR='0.76.1'
TRIVY_TAGS_URL="https://hub.docker.com/v2/repositories/aquasec/trivy/tags?page_size=100&name=${TRIVY_SERIES}."

trivy_version_error() {
  printf 'Trivy version error: %s\n' "$1" >&2
  exit 1
}

case "${1:-}" in
  --series)
    printf '%s\n' "${TRIVY_SERIES}"
    exit 0
    ;;
  --floor)
    printf '%s\n' "${TRIVY_FLOOR}"
    exit 0
    ;;
esac

for required in curl jq; do
  command -v "${required}" >/dev/null || trivy_version_error "${required} is required."
done

version_below_floor() {
  [ "$1" != "${TRIVY_FLOOR}" ] \
    && [ "$(printf '%s\n%s\n' "$1" "${TRIVY_FLOOR}" | sort -V | head -n 1)" = "$1" ]
}

series_pattern="^${TRIVY_SERIES//./\\.}\\.[0-9]+$"
requested="${TRIVY_VERSION:-}"
requested="${requested#v}"
if [ -n "${requested}" ]; then
  if [[ ! "${requested}" =~ ${series_pattern} ]]; then
    trivy_version_error "A Trivy ${TRIVY_SERIES}.x release is required: ${requested}"
  fi
  if version_below_floor "${requested}"; then
    trivy_version_error "Trivy ${requested} is below the ${TRIVY_FLOOR} floor."
  fi
fi

# Only exact X.Y.Z tags count: release candidates and other suffixed tags never
# match. Persistent catalog failures stop resolution instead of selecting an older
# scanner.
tags=()
url="${TRIVY_TAGS_URL}"
declare -A trivy_seen_pages=()
declare -A trivy_seen_tags=()
trivy_expected_count=-1
trivy_received=0
while [ -n "${url}" ]; do
  if [[ -n "${trivy_seen_pages["${url}"]:-}" ]]; then
    trivy_version_error "Catalog pagination repeats ${url}."
  fi
  trivy_seen_pages["${url}"]=1
  page="$(bash "${TRIVY_SCRIPT_DIR}/fetch-tags.sh" "${url}")"
  if ! jq -e '
    type == "object" and (.count | type == "number") and
    (.count >= 0 and .count == (.count | floor)) and
    (.results | type == "array") and
    all(.results[]; type == "object" and (.name | type == "string") and
        (.name | test("^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")) and
        (.name | test("[[:cntrl:]]") | not)) and
    has("next") and (.next == null or (.next | type == "string" and length > 0)) and
    ((.results | length) > 0 or .next == null)
  ' <<<"${page}" >/dev/null; then
    trivy_version_error "Invalid catalog page at ${url}."
  fi
  trivy_page_count="$(jq -r '.count' <<<"${page}")"
  if [ "${trivy_expected_count}" -eq -1 ]; then
    trivy_expected_count="${trivy_page_count}"
  fi
  if [ "${trivy_page_count}" -ne "${trivy_expected_count}" ]; then
    trivy_version_error "Catalog count changed during pagination; resolve again."
  fi
  trivy_page_size="$(jq -r '.results | length' <<<"${page}")"
  trivy_received=$((trivy_received + trivy_page_size))
  if [ "${trivy_received}" -gt "${trivy_expected_count}" ]; then
    trivy_version_error "Catalog contains more tags than declared."
  fi
  trivy_names="$(jq -r '.results[].name' <<<"${page}")"
  while IFS= read -r trivy_name; do
    if [ -n "${trivy_name}" ]; then
      if [[ -n "${trivy_seen_tags["${trivy_name}"]:-}" ]]; then
        trivy_version_error "Catalog repeats a tag; no scanner version selected."
      fi
      trivy_seen_tags["${trivy_name}"]=1
      tags+=("${trivy_name}")
    fi
  done <<<"${trivy_names}"
  url="$(jq -r '.next // empty' <<<"${page}")"
done
if [ "${trivy_received}" -ne "${trivy_expected_count}" ]; then
  trivy_version_error "Incomplete tag catalog; no scanner version selected."
fi

version="$(printf '%s\n' "${tags[@]}" | jq -R -r -s --arg pattern "${series_pattern}" --arg requested "${requested}" '
  [ split("\n")[]
    | select(test($pattern) and ($requested == "" or . == $requested)) ]
  | max_by(split(".") | map(tonumber)) // empty
')"
if [ -z "${version}" ]; then
  trivy_version_error "No aquasec/trivy:${requested:-${TRIVY_SERIES}.x} tag is listed at ${TRIVY_TAGS_URL}."
fi
if version_below_floor "${version}"; then
  trivy_version_error "Newest aquasec/trivy ${TRIVY_SERIES}.x is ${version}, below the ${TRIVY_FLOOR} floor."
fi
printf '%s\n' "${version}"
