#!/usr/bin/env bash
# Generates app/src/main/assets/iocs/*.tsv from public indicators of compromise.
#
# Sources:
#   Amnesty International Security Lab investigations
#     - 2021-07-18_nso          (NSO Pegasus)
#     - 2021-12-16_cytrox       (Cytrox Predator)
#     - 2023-03-29_android_campaign
#     - 2024-12-16_serbia_novispy (NoviSpy, Android)
#   AssoEchap/stalkerware-indicators (commercial stalkerware packages + C2 hosts)
#
# Re-run this script to refresh the bundled indicators; the app itself never
# downloads anything at runtime.
set -euo pipefail
cd "$(dirname "$0")/.."

RAW=${RAW_DIR:-.tmp-ioc}
OUT=app/src/main/assets/iocs
BASE=https://raw.githubusercontent.com/AmnestyTech/investigations/master
STALK=https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master

mkdir -p "$RAW" "$OUT"

fetch() { # url dest
  if [ ! -s "$2" ]; then
    curl -fsSL -m 60 -o "$2" "$1"
  fi
}

fetch "$BASE/2021-07-18_nso/domains.txt"              "$RAW/pegasus_domains.txt"
fetch "$BASE/2021-12-16_cytrox/domains.txt"           "$RAW/predator_domains.txt"
fetch "$BASE/2024-12-16_serbia_novispy/domains.txt"   "$RAW/novispy_domains.txt"
fetch "$BASE/2024-12-16_serbia_novispy/package_names.txt" "$RAW/novispy_packages.txt"
fetch "$BASE/2024-12-16_serbia_novispy/package_cert_hashes.txt" "$RAW/novispy_certs.txt"
fetch "$BASE/2024-12-16_serbia_novispy/sha256.txt" "$RAW/novispy_sha256.txt"
fetch "$BASE/2023-03-29_android_campaign/domains.txt" "$RAW/android_campaign_domains.txt"
fetch "$BASE/2023-03-29_android_campaign/android_properties.txt" "$RAW/android_props.txt"
fetch "$STALK/generated/hosts_full"                   "$RAW/stalkerware_hosts.txt"
fetch "$STALK/samples.csv"                            "$RAW/samples.csv"

norm() {
  tr -d '\r' | sed -e 's/#.*//' -e 's/[[:space:]]//g' | tr 'A-Z' 'a-z' \
    | sed -e 's/^\.*//' -e 's/\.*$//' | grep -E '^[a-z0-9][a-z0-9.-]*$' || true
}

# domain <TAB> campaign (first campaign wins, so more specific campaigns come first)
{
  norm < "$RAW/pegasus_domains.txt"          | awk 'NF{print $0 "\tPegasus (NSO)"}'
  norm < "$RAW/predator_domains.txt"         | awk 'NF{print $0 "\tPredator (Cytrox)"}'
  norm < "$RAW/novispy_domains.txt"          | awk 'NF{print $0 "\tNoviSpy"}'
  norm < "$RAW/android_campaign_domains.txt" | awk 'NF{print $0 "\tKampanye Android 2023"}'
  norm < "$RAW/stalkerware_hosts.txt"        | awk 'NF{print $0 "\tStalkerware"}'
} > "$OUT/domains.raw.tsv"
awk -F'\t' '!seen[$1]++' "$OUT/domains.raw.tsv" | LC_ALL=C sort -t$'\t' -k1,1 > "$OUT/domains.tsv"
rm -f "$OUT/domains.raw.tsv"

# package <TAB> campaign <TAB> tier(campaign|stalkerware)
{
  tr -d '\r' < "$RAW/novispy_packages.txt" | tr ' ' '\n' | grep -E '^[a-zA-Z]' \
    | awk 'NF{print $0 "\tNoviSpy\tcampaign"}'
  awk -F',' 'NR>1 { gsub(/"/,"",$2); if ($2 ~ /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$/) print $2 "\tStalkerware komersial\tstalkerware" }' \
    "$RAW/samples.csv"
} | awk -F'\t' '!seen[$1]++' \
  | grep -vE '^(android|com\.android|com\.google|com\.samsung|com\.sec\.|com\.miui|com\.xiaomi|com\.huawei|com\.oplus|com\.vivo|com\.bbk|com\.oppo|com\.realme|com\.oneplus|com\.motorola|com\.lenovo|com\.sony|com\.lg\.|com\.htc|com\.nokia|com\.zte|com\.transsion|com\.mediatek|com\.qualcomm|com\.facebook|com\.whatsapp)' \
  | LC_ALL=C sort > "$OUT/packages.tsv"

# system property <TAB> campaign
tr -d '\r' < "$RAW/android_props.txt" | sed 's/[[:space:]]//g' | grep -E '^[a-z0-9_.]+$' \
  | awk '{print $0 "\tKampanye Android 2023"}' | LC_ALL=C sort > "$OUT/props.tsv"

# exact APK file hashes (sample match) and signing-certificate hashes
{
  awk -F',' 'NR>1{gsub(/"/,"",$1); if ($1 ~ /^[0-9a-fA-F]{64}$/) print tolower($1) "\tStalkerware komersial"}' "$RAW/samples.csv"
  awk 'NF{print $0 "\tNoviSpy"}' "$RAW/novispy_sha256.txt"
} | awk -F'\t' '!seen[$1]++' | LC_ALL=C sort > "$OUT/apk_sha256.tsv"

{
  awk -F',' 'NR>1{gsub(/"/,"",$3); if ($3 ~ /^[0-9a-fA-F]{40}$/) print tolower($3) "\tsha1\tStalkerware komersial"}' "$RAW/samples.csv"
  awk 'NF{print $0 "\tsha256\tNoviSpy"}' "$RAW/novispy_certs.txt"
} | awk -F'\t' '!seen[$1 $2]++' | LC_ALL=C sort > "$OUT/certs.tsv"

echo "domains:  $(wc -l < "$OUT/domains.tsv")"
echo "packages: $(wc -l < "$OUT/packages.tsv")"
echo "props:    $(wc -l < "$OUT/props.tsv")"
echo "apk hash: $(wc -l < "$OUT/apk_sha256.tsv")"
echo "certs:    $(wc -l < "$OUT/certs.tsv")"
