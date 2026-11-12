"""ตารางพอร์ตมาตรฐาน (ใช้งานออฟไลน์) ให้บทวิเคราะห์ของ AI บอกว่าพอร์ตนั้นคือบริการอะไร เช่น พอร์ต 22 (SSH)
แก้/เพิ่มพอร์ตที่ PORT_SERVICES ที่เดียว
พอร์ตที่ไม่อยู่ในตาราง: เป็นพอร์ตต้นทาง หรือเลขตั้งแต่ EPHEMERAL_MIN ขึ้นไป = พอร์ตชั่วคราวฝั่งผู้เชื่อมต่อ (ไม่ได้บอกชนิดบริการ)
เลขต่ำกว่านั้น = ไม่ใช่พอร์ตมาตรฐาน (ห้ามเดาชื่อบริการ)
ตัวอย่าง log SSH ของ Linux: "Failed password for btc from 1.2.3.4 port 36000 ssh2" พอร์ต 36000 คือพอร์ตฝั่งผู้โจมตี ไม่ใช่บริการบนเครื่องเรา"""
import re  # ค้นหา/แทนที่ข้อความด้วย regex

PORT_SERVICES = {
    20: "FTP Data", 21: "FTP", 22: "SSH / SFTP", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 123: "NTP",
    135: "Microsoft RPC", 137: "NetBIOS Name", 138: "NetBIOS Datagram", 139: "NetBIOS Session / SMB",
    143: "IMAP", 161: "SNMP", 162: "SNMP Trap", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    464: "Kerberos Password Change", 465: "SMTPS", 514: "Syslog", 587: "SMTP Submission",
    593: "RPC over HTTP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "Microsoft SQL Server",
    1521: "Oracle Database", 1723: "PPTP VPN", 3200: "SAP Dispatcher (SAP GUI, instance 00)",
    3268: "Global Catalog (LDAP)", 3269: "Global Catalog (LDAPS)", 3300: "SAP Gateway (instance 00)",
    3306: "MySQL", 3389: "RDP", 3600: "SAP Message Server (instance 00)", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM (HTTP)", 5986: "WinRM (HTTPS)", 6379: "Redis",
    8080: "HTTP (พอร์ตสำรอง / Proxy)", 8443: "HTTPS (พอร์ตสำรอง)", 9200: "Elasticsearch", 27017: "MongoDB",
}

# ช่วงพอร์ตชั่วคราวที่ระบบปฏิบัติการสุ่มให้ฝั่งผู้เชื่อมต่อ (Linux เริ่ม 32768, Windows เริ่ม 49152)
EPHEMERAL_MIN = 32768
MAX_PORTS = 10   # ส่งเข้า prompt ไม่เกินจำนวนนี้

TEXT_SOURCE = "พอร์ตต้นทางของผู้เชื่อมต่อ สุ่มโดยระบบ ไม่ได้บอกชนิดบริการ"
TEXT_EPHEMERAL = "พอร์ตชั่วคราว มักเป็นฝั่งผู้เชื่อมต่อ ไม่ได้บอกชนิดบริการ"
TEXT_UNKNOWN = "ไม่ใช่พอร์ตมาตรฐาน ไม่ทราบชนิดบริการ"

_SRC_LABEL = r"src[\s_]*port|source[\s_]*port|sport|spt"
_DST_LABEL = r"dst[\s_]*port|dest(?:ination)?[\s_]*port|dport|dpt"
_SEP = r"\s*[:=\|]?\s*"


def describe_port(port: int, role=None) -> str:
    """คำอธิบายสั้นของพอร์ต (role = "src" / "dst" / None ตามที่ดูได้จาก log)"""
    if port in PORT_SERVICES:
        return PORT_SERVICES[port]
    if role == "src":
        return TEXT_SOURCE
    if port >= EPHEMERAL_MIN:
        return TEXT_EPHEMERAL
    return TEXT_UNKNOWN


def extract_ports(text: str) -> dict:
    """ดึงเลขพอร์ตจาก log คืน {พอร์ต: role} role = "src" / "dst" / None (เรียงตามที่พบ ไม่เกิน MAX_PORTS)"""
    text = str(text or "")
    found = []   # (ตำแหน่ง, พอร์ต, role)
    for role, pattern in (
        ("src", rf"\bfrom\s+\S+\s+port\s+(\d{{1,5}})(?!\d)"),          # log SSH: from <IP> port N
        ("src", rf"(?<![A-Za-z])(?:{_SRC_LABEL}){_SEP}(\d{{1,5}})(?!\d)"),
        ("dst", rf"(?<![A-Za-z])(?:{_DST_LABEL}){_SEP}(\d{{1,5}})(?!\d)"),
        (None, rf"(?<![A-Za-z])port{_SEP}(\d{{1,5}})(?!\d)"),
    ):
        for m in re.finditer(pattern, text, re.IGNORECASE):
            found.append((m.start(1), int(m.group(1)), role))
    ports = {}
    for _, port, role in sorted(found, key=lambda x: x[0]):   # เรียงตามตำแหน่ง (ตำแหน่งเดียวกัน: รูปแบบที่รู้ role มาก่อน)
        if not 1 <= port <= 65535:
            continue
        if port not in ports:
            if len(ports) >= MAX_PORTS:
                continue
            ports[port] = role
        elif ports[port] is None and role:
            ports[port] = role   # รู้บทบาทจากรูปแบบที่ชัดกว่า
    return ports


def ports_prompt_line(ports: dict) -> str:
    """ข้อความสรุปพอร์ตสำหรับ prompt ของ AI เช่น "22 (SSH / SFTP), 36000 (พอร์ตต้นทาง...)" ไม่มีพอร์ต = "" """
    return ", ".join(f"{p} ({describe_port(p, r)})" for p, r in ports.items())


_MENTION_RE = re.compile(r"(?<![A-Za-z])(พอร์ต|port)(\s*[:=]?\s*)(\d{1,5})(?!\d)(?!\s*[(\[（])", re.IGNORECASE)


def annotate_ports(text: str, ports: dict = None) -> str:
    """เติมวงเล็บบอกบริการหลังเลขพอร์ตที่ยังไม่มีวงเล็บ เช่น "พอร์ต 443" -> "พอร์ต 443 (HTTPS)" (ใช้ role จาก log ถ้ามี)"""
    if not text:
        return text
    ports = ports or {}

    def _sub(m):
        port = int(m.group(3))
        if not 1 <= port <= 65535:
            return m.group(0)
        return f"{m.group(0)} ({describe_port(port, ports.get(port))})"

    return _MENTION_RE.sub(_sub, str(text))
