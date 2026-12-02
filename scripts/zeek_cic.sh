#!/usr/bin/env bash
# Run Zeek offline over CICIoT2023 PCAPs, one output directory per PCAP.
#   scripts/zeek_cic.sh /path/to/CICIoT2023/pcaps data/cic
# Uses the official Docker image if zeek is not installed locally.
# For MQTT logs add the analyzer, e.g. ZEEK_EXTRA="policy/protocols/mqtt" (check your Zeek version).
set -euo pipefail
IN="${1:?usage: zeek_cic.sh PCAP_DIR OUT_DIR}"
OUT="${2:?usage: zeek_cic.sh PCAP_DIR OUT_DIR}"
mkdir -p "$OUT"
for pcap in "$IN"/*.pcap*; do
  [ -e "$pcap" ] || { echo "no .pcap files in $IN"; exit 1; }
  name="$(basename "${pcap%%.pcap*}")"
  dest="$OUT/$name"; mkdir -p "$dest"
  abs_pcap="$(cd "$(dirname "$pcap")" && pwd)/$(basename "$pcap")"   # resolve before cd
  echo "zeek: $pcap -> $dest"
  if command -v zeek >/dev/null; then
    # A pcap cut short by a partial download ends mid-packet; Zeek warns and keeps
    # everything before it, so a non-zero exit here is not fatal.
    (cd "$dest" && zeek -C -r "$abs_pcap" ${ZEEK_EXTRA:-}) || echo "  (zeek exited non-zero; check $dest/conn.log exists)"
  else
    docker run --rm -v "$(realpath "$IN")":/in:ro -v "$(realpath "$dest")":/out -w /out \
      zeek/zeek:latest zeek -C -r "/in/$(basename "$pcap")" ${ZEEK_EXTRA:-}
  fi
done
