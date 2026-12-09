#!/bin/sh
# ตรวจไลบรารี Python ที่ติดตั้งจริงใน .venv ว่ามีช่องโหว่ที่รู้จักหรือไม่ (pip-audit)
# ตรวจอย่างเดียว ไม่ติดตั้ง/ไม่อัปเกรด/ไม่แตะ DB หรือ .env
# ส่งออกไปภายนอกเฉพาะชื่อ+เวอร์ชันไลบรารี (ถามฐานข้อมูลช่องโหว่ของ PyPI/OSV)
# รัน: sh deploy/check_vulns.sh   (จากโฟลเดอร์แอป หรือที่ไหนก็ได้)
# ผล: "No known vulnerabilities found" = ปลอดภัย / มีตาราง = ไลบรารี + เวอร์ชันที่แก้แล้ว (Fix Versions)
set -e
cd "$(dirname "$0")/.."

if command -v uv >/dev/null 2>&1; then UV=uv
elif [ -x "$HOME/.local/bin/uv" ]; then UV="$HOME/.local/bin/uv"
else echo "ไม่พบ uv (ติดตั้ง: curl -LsSf https://astral.sh/uv/install.sh | sh)"; exit 2
fi

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
# รายชื่อทุกไลบรารีใน .venv รวมตัวที่ติดมาด้วย (เช่น torch ของ easyocr) ไม่ใช่แค่ requirements.txt
"$UV" pip freeze --python .venv/bin/python | grep -E '^[A-Za-z0-9_.-]+==' > "$TMP"
echo "ตรวจ $(wc -l < "$TMP") ไลบรารีใน .venv ..."
"$UV" tool run pip-audit -r "$TMP" --no-deps --disable-pip --progress-spinner off
