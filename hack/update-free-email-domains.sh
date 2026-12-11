#!/usr/bin/env bash
# Refreshes internal/knowndomain/free_email_domains.txt from
# github.com/Kikobeats/free-email-domains (MIT License).
set -euo pipefail

repo="Kikobeats/free-email-domains"
out="$(dirname "$0")/../internal/knowndomain/free_email_domains.txt"

sha="$(curl -sSfL "https://api.github.com/repos/${repo}/commits/master" | jq -r .sha)"

{
	echo "# Free email providers, from github.com/${repo}"
	echo "# (MIT License, see LICENSE-free-email-domains) at commit ${sha}."
	echo "# Refresh with hack/update-free-email-domains.sh."
	curl -sSfL "https://raw.githubusercontent.com/${repo}/${sha}/domains.json" |
		jq -r '.[] | ascii_downcase | rtrimstr(".") | select(length > 0)' |
		LC_ALL=C sort -u
} >"${out}.tmp"
mv "${out}.tmp" "${out}"

echo "Wrote $(grep -vc '^#' "${out}") domains to ${out}"
