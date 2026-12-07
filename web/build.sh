#!/usr/bin/env bash
# Netlify build step: writes config.js with the Streamlit app URL taken from
# the STREAMLIT_APP_URL environment variable (set in the Netlify dashboard).
set -euo pipefail

URL="${STREAMLIT_APP_URL:-}"
URL="${URL%/}"   # drop a trailing slash

if [[ -z "$URL" ]]; then
  echo "WARNING: STREAMLIT_APP_URL is not set. The page will show setup instructions."
elif [[ ! "$URL" =~ ^https://[A-Za-z0-9.-]+\.(streamlit\.app|streamlitapp\.com)(/[A-Za-z0-9._~/-]*)?$ ]]; then
  echo "ERROR: STREAMLIT_APP_URL must look like https://your-app.streamlit.app (got: $URL)"
  exit 1
fi

printf 'window.CODEGUARDIAN_APP_URL = "%s";\n' "$URL" > config.js
echo "Wrote config.js -> ${URL:-<not set>}"
