"""ลบข้อมูลทั้งหมดในตาราง vendor_incidents (DB เดียวกับที่ตัวโปรแกรมใช้)

รันจากโฟลเดอร์โปรเจกต์: python -m backend.clear_db
"""
from backend.db_manager import DB_NAME, init_db, get_connection


# ลบทุกแถวในตาราง vendor_incidents (ต้องสำรอง DB ก่อนรัน)
def clear_all():
    init_db()  # กันกรณีไฟล์ DB ยังไม่มีตาราง
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM vendor_incidents;")
        conn.commit()
        print(f"✅ ลบข้อมูลทั้งหมดออกเรียบร้อยแล้ว! (จำนวน Row ที่ถูกลบ: {cursor.rowcount})")
    finally:
        conn.close()


if __name__ == "__main__":
    import os
    print(f"⚠️ จะลบข้อมูลทั้งหมดใน: {os.path.abspath(DB_NAME)}")
    if input("พิมพ์ YES (ตัวพิมพ์ใหญ่) เพื่อยืนยันการลบ: ").strip() == "YES":
        clear_all()
    else:
        print("ยกเลิก ไม่มีการลบข้อมูล")
