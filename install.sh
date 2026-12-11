#!/usr/bin/env bash
# Install the pieces va-report cannot carry inside the binary.
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(pwd)"

echo "== 1. TH SarabunPSK =="
FONT_DIR="$ROOT/vendor/fonts"
if [ ! -d "$FONT_DIR" ]; then
  echo "   !! $FONT_DIR missing" >&2
  exit 1
fi
n=$(ls -1 "$FONT_DIR"/*.ttf 2>/dev/null | wc -l)
echo "   bundled: $n ttf"

# 1a) Self-contained config used by the renderer (FONTCONFIG_FILE is set by the binary).
cat > "$FONT_DIR/fontconfig.conf" <<EOF
<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "fonts.dtd">
<fontconfig>
  <include ignore_missing="yes">/etc/fonts/fonts.conf</include>
  <dir>$FONT_DIR</dir>
  <alias binding="same">
    <family>TH SarabunPSK</family>
    <prefer><family>TH Sarabun PSK</family></prefer>
  </alias>
  <alias binding="same">
    <family>THSarabunPSK</family>
    <prefer><family>TH Sarabun PSK</family></prefer>
  </alias>
</fontconfig>
EOF
echo "   wrote $FONT_DIR/fontconfig.conf"

# 1b) Also install into the user font dir so desktop apps (Word, LibreOffice UI) see it.
#     XDG_DATA_HOME wins when set; on many servers it is not ~/.local/share.
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
mkdir -p "$DATA_HOME/fonts"
cp -f "$FONT_DIR"/*.ttf "$DATA_HOME/fonts/"
echo "   copied $n font file(s) to $DATA_HOME/fonts"
command -v fc-cache >/dev/null 2>&1 && fc-cache -f >/dev/null 2>&1 || true

echo "   host fc-match: $(fc-match 'TH SarabunPSK' 2>/dev/null || echo 'fc-match not found')"
echo "   with bundled conf: $(FONTCONFIG_FILE="$FONT_DIR/fontconfig.conf" fc-match 'TH SarabunPSK' 2>/dev/null || true)"

echo "== 2. tools =="
for t in python3 soffice fc-cache; do
  if command -v "$t" >/dev/null 2>&1; then echo "   $t: ok"; else echo "   $t: MISSING"; fi
done

echo "== 3. self check =="
if [ -x target/release/va-report ]; then
  ./target/release/va-report doctor
else
  echo "   build first: cargo build --release"
fi

cat <<'NEXT'

Next:
  ./target/release/va-report serve            # web UI on http://127.0.0.1:8787
  ./target/release/va-report kb sync          # refresh CISA KEV / NVD
  ./target/release/va-report build scan.json --out va_out

Windows / macOS: the .docx carries the font name, so install the four TTFs from
vendor/fonts/ into the OS before opening the report there.
NEXT
