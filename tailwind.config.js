// ตั้งค่า build Tailwind CSS (9 ธ.ค. 2026 แทนสคริปต์ cdn.tailwindcss.com ที่ล็อกเวอร์ชัน/ทำ SRI ไม่ได้)
// ผลลัพธ์ = frontend/css/tailwind.css (เก็บใน git) ต้อง build ใหม่ทุกครั้งที่ใช้คลาส Tailwind ใหม่ในหน้าเว็บ
// วิธี build ดูใน CLAUDE.md (Tailwind 3.4.17 เวอร์ชันเดียวกับที่ CDN เคยใช้) smoke test เตือนถ้าลืม build
module.exports = {
  content: ["./frontend/index.html", "./frontend/js/**/*.js"],
  theme: { extend: {} },
  plugins: [],
};
