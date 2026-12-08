"""สร้างบัญชี Admin คนแรก (หรือรีเซ็ตรหัสผ่านเมื่อเข้าระบบไม่ได้และไม่มี Admin คนอื่นช่วย)

วิธีใช้ (รันจากโฟลเดอร์โปรเจกต์ เพื่อให้อ่านค่า SOC_DB_PATH จาก .env เจอ):
    python create_admin.py                  สร้าง Admin ใหม่ (ถามชื่อผู้ใช้ ชื่อที่แสดง และรหัสผ่าน)
    python create_admin.py --reset ชื่อ      ตั้งรหัสผ่านใหม่ให้บัญชีที่มีอยู่ (ปลดล็อกและเปิดบัญชีให้ด้วย)
    python create_admin.py --reset-2fa ชื่อ  ล้าง 2FA ของบัญชี (ทำโทรศัพท์หาย/เปลี่ยนเครื่อง) ครั้งหน้าที่ล็อกอินจะต้องสแกน QR ตั้งค่าใหม่
    python create_admin.py --set-email ชื่อ อีเมล   ใส่อีเมล Microsoft ให้บัญชี (สำหรับล็อกอินด้วย SSO) ใส่ "-" แทนอีเมล = เลิกผูก

รหัสผ่านพิมพ์ในหน้าต่างนี้ (ไม่แสดงตัวอักษรที่พิมพ์) ไม่มีรหัสผ่านเริ่มต้นฝังในโค้ด
สคริปต์นี้เขียน DB จริง (ตาม SOC_DB_PATH) รันเมื่อตั้งใจเท่านั้น
"""
import sys  # ข้อมูลระบบ/ตัวรันโปรแกรม (เช่น argv, exit)
import getpass  # รับรหัสผ่านโดยไม่แสดงบนจอ

from backend import auth, db_manager


# ถามรหัสผ่านสองรอบในเทอร์มินัลและตรวจตามเกณฑ์
def ask_password(username: str) -> str:
    while True:
        pw1 = getpass.getpass("รหัสผ่าน (อย่างน้อย %d ตัวอักษร): " % auth.MIN_PASSWORD_LEN)
        err = auth.check_password_policy(pw1, username)
        if err:
            print("  ->", err)
            continue
        if pw1 != getpass.getpass("พิมพ์รหัสผ่านอีกครั้ง: "):
            print("  -> รหัสผ่านสองครั้งไม่ตรงกัน")
            continue
        return pw1


# สร้าง Admin คนแรก หรือรีเซ็ตรหัสผ่าน/2FA ตามออปชัน (เขียน DB จริง)
def main():
    db_manager.init_db()
    auth.init_auth_tables()
    print("ฐานข้อมูล:", db_manager.DB_NAME)

    if len(sys.argv) >= 3 and sys.argv[1] == "--reset":
        username = sys.argv[2].strip()
        pw = ask_password(username)
        if auth.set_password_cli(username, pw):
            print(f"✅ ตั้งรหัสผ่านใหม่ให้ {username} แล้ว (ปลดล็อกและเปิดบัญชีให้แล้ว)")
        else:
            print(f"❌ ไม่พบบัญชี {username}")
            sys.exit(1)
        return

    if len(sys.argv) >= 3 and sys.argv[1] == "--reset-2fa":
        username = sys.argv[2].strip()
        if auth.reset_2fa_cli(username):
            print(f"✅ ล้าง 2FA ของ {username} แล้ว ครั้งหน้าที่ล็อกอินต้องสแกน QR ตั้งค่าใหม่")
        else:
            print(f"❌ ไม่พบบัญชี {username}")
            sys.exit(1)
        return

    if len(sys.argv) >= 4 and sys.argv[1] == "--set-email":
        username = sys.argv[2].strip()
        email = "" if sys.argv[3].strip() == "-" else sys.argv[3].strip()
        try:
            found = auth.set_email_cli(username, email)
        except ValueError as e:
            print("❌", e)
            sys.exit(1)
        if not found:
            print(f"❌ ไม่พบบัญชี {username}")
            sys.exit(1)
        print(f"✅ ตั้งอีเมล Microsoft ของ {username} เป็น {email or '(เลิกผูก)'} แล้ว" if email else f"✅ เลิกผูกอีเมล Microsoft ของ {username} แล้ว")
        return

    if len(sys.argv) > 1:
        print(__doc__)
        sys.exit(1)

    if auth.has_any_user():
        print("มีบัญชีอยู่แล้ว ถ้าจะเพิ่มบัญชีใหม่ให้ล็อกอินด้วย Admin แล้วใช้เมนู 'จัดการบัญชี' ในหน้าเว็บ")
        print("(ถ้าลืมรหัสผ่าน Admin ให้รัน: python create_admin.py --reset ชื่อผู้ใช้)")
        sys.exit(1)

    username = input("ชื่อผู้ใช้ (a-z 0-9 . _ - ยาว 3-40 ตัว): ").strip()
    display = input("ชื่อที่แสดง (เว้นว่างได้): ").strip()
    pw = ask_password(username)
    try:
        user = auth.create_user(username, display, "admin", pw, must_change=False)
    except ValueError as e:
        print("❌", e)
        sys.exit(1)
    print(f"✅ สร้าง Admin '{user['username']}' แล้ว เปิด http://127.0.0.1:8000 แล้วล็อกอินได้เลย")


if __name__ == "__main__":
    main()
