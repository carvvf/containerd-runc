#!/usr/bin/env bash
# Fetch one Trivy tag-catalog page. Emit only a complete successful response.
# This policy is deliberately local to the catalog: a missing image manifest or an
# authentication refusal elsewhere must not become a retryable 404.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "Usage: fetch-tags.sh DOCKER_HUB_TRIVY_TAGS_URL" >&2
  exit 64
fi
trivy_url="$1"
case "${trivy_url}" in
  https://hub.docker.com/v2/repositories/aquasec/trivy/tags | \
  https://hub.docker.com/v2/repositories/aquasec/trivy/tags\?* | \
  https://hub.docker.com/v2/repositories/aquasec/trivy/tags/ | \
  https://hub.docker.com/v2/repositories/aquasec/trivy/tags/\?* | \
  https://hub.docker.com/v2/namespaces/aquasec/repositories/trivy/tags | \
  https://hub.docker.com/v2/namespaces/aquasec/repositories/trivy/tags\?* | \
  https://hub.docker.com/v2/namespaces/aquasec/repositories/trivy/tags/ | \
  https://hub.docker.com/v2/namespaces/aquasec/repositories/trivy/tags/\?*) ;;
  *) echo "[Trivy catalog] Unexpected catalog URL: ${trivy_url}" >&2; exit 64 ;;
esac
if [[ "${trivy_url}" =~ [[:space:]] ]]; then
  echo "[Trivy catalog] Whitespace is not allowed in catalog URLs." >&2
  exit 64
fi

trivy_work="$(mktemp -d)"
trap 'rm -rf "${trivy_work}"' EXIT
trivy_started="${SECONDS}"
trivy_budget=150
trivy_attempt=1
trivy_pause=2

while [ "${trivy_attempt}" -le 4 ]; do
  trivy_remaining=$((trivy_budget - (SECONDS - trivy_started)))
  if [ "${trivy_remaining}" -le 0 ]; then
    echo "[Trivy catalog] Request budget exhausted for ${trivy_url}." >&2
    exit 1
  fi
  trivy_timeout=30
  if [ "${trivy_remaining}" -lt "${trivy_timeout}" ]; then
    trivy_timeout="${trivy_remaining}"
  fi
  # curl's native retries are disabled here: one bounded loop owns the attempt count.
  # Separate files discard partial bodies and headers before every new attempt.
  : > "${trivy_work}/body"
  : > "${trivy_work}/headers"
  trivy_status=0
  trivy_http="$(curl --disable --silent --show-error --location --max-redirs 3 \
    --proto '=https' --proto-redir '=https' --retry 0 \
    --connect-timeout 5 --max-time "${trivy_timeout}" \
    --dump-header "${trivy_work}/headers" --output "${trivy_work}/body" \
    --write-out '%{http_code}' "${trivy_url}" 2> "${trivy_work}/error")" || trivy_status=$?
  if [ "${trivy_status}" -eq 0 ] && [ "${trivy_http}" = 200 ]; then
    cat "${trivy_work}/body"
    exit 0
  fi

  cat "${trivy_work}/error" >&2
  printf '[Trivy catalog] Attempt %s/4 failed: HTTP %s, curl exit %s, URL %s.\n' \
    "${trivy_attempt}" "${trivy_http:-unknown}" "${trivy_status}" "${trivy_url}" >&2
  trivy_retry=false
  if [ "${trivy_status}" -eq 0 ]; then
    case "${trivy_http}" in
      404 | 408 | 425 | 429 | 500 | 502 | 503 | 504 | 522 | 524) trivy_retry=true ;;
    esac
  else
    # DNS, connection, timeout, interrupted transfer and HTTP/2/3 transport failures.
    # Local configuration and certificate-validation failures (notably 60/77) fail now.
    case "${trivy_status}" in
      5 | 6 | 7 | 16 | 18 | 28 | 35 | 52 | 55 | 56 | 92 | 95 | 96) trivy_retry=true ;;
    esac
  fi
  if [ "${trivy_retry}" != true ] || [ "${trivy_attempt}" -eq 4 ]; then
    echo "[Trivy catalog] Cannot fetch a complete catalog page; stopping." >&2
    exit 1
  fi

  # A redirect can produce several header blocks. Only the last response's hint counts.
  trivy_retry_after="$(awk '
    /^HTTP\// { value = "" }
    tolower($1) == "retry-after:" {
      sub(/^[^:]*:[ \t]*/, ""); sub(/[ \t\r]+$/, ""); value = $0
    }
    END { print value }
  ' "${trivy_work}/headers")"
  trivy_hint=0
  if [[ "${trivy_retry_after}" =~ ^[0-9]+$ ]]; then
    trivy_retry_after="$(printf '%s\n' "${trivy_retry_after}" | sed 's/^0*//')"
    trivy_retry_after="${trivy_retry_after:-0}"
    if [ "${#trivy_retry_after}" -gt 9 ]; then
      echo "[Trivy catalog] Retry-After exceeds the request budget; stopping." >&2
      exit 1
    fi
    trivy_hint=$((10#${trivy_retry_after}))
  elif [ -n "${trivy_retry_after}" ]; then
    # Invalid optional hints leave the normal backoff in force; they never remove limits.
    if trivy_hint_date="$(LC_ALL=C date --date="${trivy_retry_after}" +%s 2>/dev/null)"; then
      trivy_now="$(date +%s)"
      trivy_hint=$((trivy_hint_date - trivy_now))
    fi
  fi
  trivy_wait="${trivy_pause}"
  if [ "${trivy_hint}" -gt "${trivy_wait}" ]; then
    trivy_wait="${trivy_hint}"
  fi
  trivy_remaining=$((trivy_budget - (SECONDS - trivy_started)))
  if [ "${trivy_wait}" -ge "${trivy_remaining}" ]; then
    echo "[Trivy catalog] Backoff or Retry-After exceeds the request budget; stopping." >&2
    exit 1
  fi
  echo "[Trivy catalog] Retrying in ${trivy_wait} seconds." >&2
  sleep "${trivy_wait}"
  trivy_pause=$((trivy_pause * 2))
  trivy_attempt=$((trivy_attempt + 1))
done
