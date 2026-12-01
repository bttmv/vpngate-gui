#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
VPN Gate GUI  -  واجهة رسومية لجلب خوادم VPN Gate والاتصال بها (Parrot OS / Debian)

الفكرة: نفس الطريقة اليدوية (استيراد ملف .ovpn بمنفذ TCP 443 داخل NetworkManager)
لكن بنقرة واحدة. يدعم وضعين للاتصال:
  1) NetworkManager  (الأفضل، يضبط DNS والمسارات تلقائياً)
  2) OpenVPN مباشر   (عبر pkexec)
"""
import base64
import csv
import io
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from PyQt5.QtCore import Qt, QObject, QProcess, QThread, QTimer, pyqtSignal
from PyQt5.QtGui import QIcon
from PyQt5.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QFileDialog, QHBoxLayout, QHeaderView,
    QLabel, QLineEdit, QMainWindow, QMessageBox, QPlainTextEdit, QPushButton,
    QTableWidget, QTableWidgetItem, QAbstractItemView, QVBoxLayout, QWidget,
)

APP = "vpngate-gui"
CACHE_DIR = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / APP
CACHE_FILE = CACHE_DIR / "servers.csv"
API_URLS = [
    "http://www.vpngate.net/api/iphone/",
    "https://www.vpngate.net/api/iphone/",
]
CIPHERS = "AES-256-GCM:AES-128-GCM:AES-128-CBC"

# توجيهات خطيرة يجب حذفها من ملفات الخوادم العامة (غير موثوقة) قبل تشغيلها كـ root
DANGEROUS = {
    "up", "down", "down-pre", "route-up", "route-pre-down", "tls-verify",
    "ipchange", "client-connect", "client-disconnect", "learn-address",
    "auth-user-pass-verify", "up-restart", "plugin", "script-security",
    "setenv", "setenv-safe", "management", "management-client",
    "management-hold", "management-client-user", "management-client-group",
    "cd", "chroot", "daemon", "log", "log-append", "writepid", "status",
    "config", "providers", "engine", "tmp-dir",
}


# --------------------------------------------------------------------------
# أدوات مساعدة
# --------------------------------------------------------------------------
def find_bin(name):
    extra = ":/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin"
    return shutil.which(name, path=os.environ.get("PATH", "") + extra)


def nm_openvpn_available():
    if not find_bin("nmcli"):
        return False
    for d in ("/usr/lib/NetworkManager/VPN", "/etc/NetworkManager/VPN",
              "/usr/lib64/NetworkManager/VPN"):
        if (Path(d) / "nm-openvpn-service.name").exists():
            return True
    return False


def openvpn_version(exe):
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True,
                             timeout=10).stdout
        m = re.search(r"OpenVPN (\d+)\.(\d+)", out)
        if m:
            return int(m.group(1)), int(m.group(2))
    except Exception:
        pass
    return (2, 5)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sanitize_config(cfg):
    out = []
    for line in cfg.replace("\r", "").split("\n"):
        s = line.strip()
        if s and not s.startswith(("#", ";", "<", "-")):
            tok = s.split(None, 1)[0].lower().lstrip("-")
            if tok in DANGEROUS:
                continue
        out.append(line)
    return "\n".join(out).rstrip() + "\n"


def _i(v):
    try:
        return int(float(v))
    except Exception:
        return 0


@dataclass
class Server:
    host: str
    ip: str
    score: int
    ping: int
    speed: int
    country: str
    cc: str
    sessions: int
    config: str
    proto: str
    port: int


def detect_proto_port(cfg):
    proto, port = "udp", 1194
    m = re.search(r"^\s*proto\s+(\w+)", cfg, re.M)
    if m:
        proto = m.group(1).lower().replace("-client", "")
    m = re.search(r"^\s*remote\s+\S+\s+(\d+)", cfg, re.M)
    if m:
        port = int(m.group(1))
    return proto, port


def parse_list(text):
    lines = [l for l in text.replace("\r", "").split("\n")
             if l.strip() and not l.startswith("*")]
    if lines and lines[0].startswith("#"):
        lines[0] = lines[0][1:]
    servers = []
    for r in csv.DictReader(io.StringIO("\n".join(lines))):
        try:
            b64 = r.get("OpenVPN_ConfigData_Base64") or ""
            if not b64:
                continue
            cfg = base64.b64decode(b64).decode("utf-8", "replace")
            proto, port = detect_proto_port(cfg)
            servers.append(Server(
                host=r.get("HostName", ""), ip=r.get("IP", ""),
                score=_i(r.get("Score")), ping=_i(r.get("Ping")),
                speed=_i(r.get("Speed")), country=r.get("CountryLong", ""),
                cc=r.get("CountryShort", ""),
                sessions=_i(r.get("NumVpnSessions")),
                config=cfg, proto=proto, port=port))
        except Exception:
            continue
    return servers


# --------------------------------------------------------------------------
# جلب القائمة
# --------------------------------------------------------------------------
class FetchThread(QThread):
    done = pyqtSignal(list, str)
    failed = pyqtSignal(str)

    def __init__(self, urls, parent=None):
        super().__init__(parent)
        self.urls = urls

    def run(self):
        errs = []
        for u in self.urls:
            try:
                req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=25) as r:
                    data = r.read().decode("utf-8", "replace")
                servers = parse_list(data)
                if servers:
                    try:
                        CACHE_DIR.mkdir(parents=True, exist_ok=True)
                        CACHE_FILE.write_text(data, encoding="utf-8")
                    except Exception:
                        pass
                    self.done.emit(servers, u)
                    return
                errs.append(f"{u}: القائمة فارغة")
            except Exception as e:
                errs.append(f"{u}: {e}")
        self.failed.emit("\n".join(errs))


# --------------------------------------------------------------------------
# الاتصال: NetworkManager
# --------------------------------------------------------------------------
class NMStartThread(QThread):
    log = pyqtSignal(str)
    ok = pyqtSignal()
    fail = pyqtSignal(str)

    def __init__(self, name, path, parent=None):
        super().__init__(parent)
        self.name, self.path = name, path

    @staticmethod
    def sh(args, timeout=120):
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()

    def run(self):
        n = self.name
        try:
            self.sh(["nmcli", "connection", "delete", n], 20)
            rc, out = self.sh(["nmcli", "connection", "import", "type", "openvpn",
                               "file", self.path], 30)
            self.log.emit(out)
            if rc != 0:
                self.fail.emit("فشل استيراد الإعداد. تأكد من تثبيت network-manager-openvpn.")
                return
            # تعديل التشفير ليتوافق مع OpenVPN 2.5/2.6 (قد يفشل على الإصدارات القديمة، لا بأس)
            rc, out = self.sh(["nmcli", "connection", "modify", n, "+vpn.data",
                               f"data-ciphers-fallback=AES-128-CBC,data-ciphers={CIPHERS}"], 20)
            if rc != 0:
                self.log.emit("(تعذّر ضبط data-ciphers، سنكمل بالإعداد الافتراضي)")
            self.sh(["nmcli", "connection", "modify", n, "connection.autoconnect", "no"], 20)
            self.log.emit("جارٍ الاتصال...")
            rc, out = self.sh(["nmcli", "--wait", "60", "connection", "up", n], 90)
            self.log.emit(out)
            if rc == 0:
                self.ok.emit()
            else:
                self.fail.emit("فشل الاتصال بهذا الخادم، جرّب خادماً آخر.")
        except Exception as e:
            self.fail.emit(str(e))


class NMBackend(QObject):
    log = pyqtSignal(str)
    state = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.name = None
        self.tmp = None
        self.thread = None
        self._stopping = False

    def start(self, s):
        self._stopping = False
        self.name = f"vpngate_{s.ip}_{s.proto}_{s.port}"
        self.tmp = tempfile.mkdtemp(prefix="vpngate-")
        path = os.path.join(self.tmp, self.name + ".ovpn")
        with open(path, "w", encoding="utf-8") as f:
            f.write(sanitize_config(s.config))
        os.chmod(path, 0o600)
        self.state.emit("connecting")
        self.thread = NMStartThread(self.name, path, self)
        self.thread.log.connect(self.log)
        self.thread.ok.connect(self._ok)
        self.thread.fail.connect(self._fail)
        self.thread.start()

    def _ok(self):
        if not self._stopping:
            self.state.emit("connected")

    def _fail(self, msg):
        if self._stopping:
            return
        self.log.emit(msg)
        self._cleanup(delete_conn=True)
        self.state.emit("error")

    def _cleanup(self, delete_conn=True):
        if self.name and delete_conn:
            subprocess.run(["nmcli", "connection", "delete", self.name],
                           capture_output=True, timeout=20)
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)
            self.tmp = None

    def stop(self, wait=False):
        self._stopping = True
        if self.name:
            try:
                subprocess.run(["nmcli", "connection", "down", self.name],
                               capture_output=True, timeout=30)
            except Exception:
                pass
            self._cleanup(True)
        self.state.emit("disconnected")


# --------------------------------------------------------------------------
# الاتصال: OpenVPN مباشر
# --------------------------------------------------------------------------
class DirectBackend(QObject):
    log = pyqtSignal(str)
    state = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.proc = None
        self.tmp = None
        self.mport = 0
        self.mpw = ""
        self._stopping = False

    def start(self, s):
        exe = find_bin("openvpn")
        if not exe:
            self.log.emit("openvpn غير مثبّت:  sudo apt install openvpn")
            self.state.emit("error")
            return
        self._stopping = False
        self.tmp = tempfile.mkdtemp(prefix="vpngate-")
        cfg = os.path.join(self.tmp, "server.ovpn")
        with open(cfg, "w", encoding="utf-8") as f:
            f.write(sanitize_config(s.config))
        os.chmod(cfg, 0o600)
        pwf = os.path.join(self.tmp, "mgmt.pw")
        self.mpw = secrets.token_hex(8)
        with open(pwf, "w") as f:
            f.write(self.mpw + "\n")
        os.chmod(pwf, 0o600)
        self.mport = free_port()

        ver = openvpn_version(exe)
        cipher_opt = "--data-ciphers" if ver >= (2, 5) else "--ncp-ciphers"
        args = [exe, "--config", cfg, "--auth-nocache", "--verb", "3",
                "--connect-retry-max", "2",
                "--management", "127.0.0.1", str(self.mport), pwf,
                cipher_opt, CIPHERS]
        for helper in ("/etc/openvpn/update-systemd-resolved",
                       "/etc/openvpn/update-resolv-conf"):
            if os.path.exists(helper):
                args += ["--script-security", "2", "--up", helper, "--down", helper]
                if "systemd" in helper:
                    args += ["--down-pre"]
                break
        else:
            self.log.emit("تنبيه: لا يوجد سكربت DNS؛ يُفضّل وضع NetworkManager.")

        prog = args
        if os.geteuid() != 0:
            pk = find_bin("pkexec")
            if not pk:
                self.log.emit("pkexec غير موجود. ثبّت:  sudo apt install pkexec")
                self.state.emit("error")
                return
            prog = [pk] + args

        self.state.emit("connecting")
        self.proc = QProcess(self)
        self.proc.setProcessChannelMode(QProcess.MergedChannels)
        self.proc.readyRead.connect(self._read)
        self.proc.finished.connect(self._finished)
        self.proc.start(prog[0], prog[1:])

    def _read(self):
        data = bytes(self.proc.readAll()).decode("utf-8", "replace")
        for line in data.splitlines():
            self.log.emit(line)
            if "Initialization Sequence Completed" in line:
                self.state.emit("connected")

    def _finished(self, code, _status):
        if code in (126, 127) and not self._stopping:
            self.log.emit("أُلغي إذن الصلاحيات أو تعذّر تشغيل pkexec.")
        if self.tmp:
            shutil.rmtree(self.tmp, ignore_errors=True)
            self.tmp = None
        self.proc = None
        self.state.emit("disconnected" if (self._stopping or code == 0) else "error")

    def stop(self, wait=False):
        self._stopping = True
        if not self.proc:
            self.state.emit("disconnected")
            return
        try:
            with socket.create_connection(("127.0.0.1", self.mport), timeout=3) as c:
                c.sendall((self.mpw + "\n").encode())
                time.sleep(0.3)
                c.sendall(b"signal SIGTERM\n")
        except Exception as e:
            self.log.emit(f"تعذّر إرسال إشارة الإيقاف: {e}")
            self.proc.terminate()
        if wait:
            self.proc.waitForFinished(5000)


# --------------------------------------------------------------------------
# الواجهة
# --------------------------------------------------------------------------
class NumItem(QTableWidgetItem):
    def __init__(self, value, text=None):
        super().__init__(text if text is not None else str(value))
        self._v = value
        self.setTextAlignment(Qt.AlignCenter)

    def __lt__(self, other):
        if isinstance(other, NumItem):
            return self._v < other._v
        return super().__lt__(other)


COLS = ["الدولة", "IP", "البروتوكول", "المنفذ", "السرعة (Mbps)", "Ping (ms)",
        "الجلسات", "الجودة"]


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("VPN Gate GUI — كسر الحجب")
        self.setWindowIcon(QIcon.fromTheme("network-vpn"))
        self.resize(1020, 700)
        self.all, self.view = [], []
        self.backend = None
        self.fetcher = None
        self.active = False

        root = QWidget()
        self.setCentralWidget(root)
        v = QVBoxLayout(root)

        top = QHBoxLayout()
        self.btn_refresh = QPushButton("⟳ تحديث القائمة")
        self.btn_import = QPushButton("📂 استيراد CSV")
        self.chk_tcp = QCheckBox("TCP 443 فقط (الأنسب لكسر الحجب)")
        self.chk_tcp.setChecked(True)
        self.cmb_country = QComboBox()
        self.cmb_country.addItem("كل الدول", "")
        self.edt_search = QLineEdit()
        self.edt_search.setPlaceholderText("بحث (IP / دولة)...")
        self.cmb_backend = QComboBox()
        self.cmb_backend.addItem("NetworkManager (موصى به)", "nm")
        self.cmb_backend.addItem("OpenVPN مباشر", "direct")
        if not nm_openvpn_available():
            self.cmb_backend.setCurrentIndex(1)
        for w in (self.btn_refresh, self.btn_import, self.chk_tcp,
                  self.cmb_country, self.edt_search, self.cmb_backend):
            top.addWidget(w)
        top.setStretchFactor(self.edt_search, 1)
        v.addLayout(top)

        self.table = QTableWidget(0, len(COLS))
        self.table.setHorizontalHeaderLabels(COLS)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setSortingEnabled(True)
        v.addWidget(self.table, 1)

        bottom = QHBoxLayout()
        self.btn_connect = QPushButton("🔌 اتصال بالخادم المحدد")
        self.btn_disc = QPushButton("⏹ قطع الاتصال")
        self.btn_disc.setEnabled(False)
        self.lbl = QLabel("غير متصل")
        self.lbl.setStyleSheet("font-weight:bold;")
        bottom.addWidget(self.btn_connect)
        bottom.addWidget(self.btn_disc)
        bottom.addWidget(self.lbl, 1)
        v.addLayout(bottom)

        self.logbox = QPlainTextEdit()
        self.logbox.setReadOnly(True)
        self.logbox.setMaximumHeight(150)
        self.logbox.setLayoutDirection(Qt.LeftToRight)
        v.addWidget(self.logbox)

        self.btn_refresh.clicked.connect(self.refresh)
        self.btn_import.clicked.connect(self.import_csv)
        self.chk_tcp.toggled.connect(self.populate)
        self.cmb_country.currentIndexChanged.connect(self.populate)
        self.edt_search.textChanged.connect(self.populate)
        self.btn_connect.clicked.connect(self.connect_selected)
        self.btn_disc.clicked.connect(self.disconnect)
        self.table.doubleClicked.connect(lambda *_: self.connect_selected())

        if CACHE_FILE.exists():
            try:
                self.set_servers(parse_list(CACHE_FILE.read_text(encoding="utf-8")))
                self.log("تم تحميل القائمة المخزّنة.")
            except Exception:
                pass
        QTimer.singleShot(300, self.refresh)

    # ---- سجل
    def log(self, text):
        if text:
            self.logbox.appendPlainText(text)

    # ---- القائمة
    def refresh(self):
        if self.fetcher and self.fetcher.isRunning():
            return
        self.btn_refresh.setEnabled(False)
        self.lbl.setText("جارٍ جلب القائمة...")
        self.fetcher = FetchThread(API_URLS, self)
        self.fetcher.done.connect(self._fetched)
        self.fetcher.failed.connect(self._fetch_failed)
        self.fetcher.start()

    def _fetched(self, servers, url):
        self.btn_refresh.setEnabled(True)
        self.set_servers(servers)
        self.log(f"تم جلب {len(servers)} خادم من {url}")
        self.lbl.setText("غير متصل" if not self.active else self.lbl.text())

    def _fetch_failed(self, msg):
        self.btn_refresh.setEnabled(True)
        self.lbl.setText("تعذّر جلب القائمة")
        self.log("فشل جلب القائمة (قد يكون موقع vpngate محجوباً):\n" + msg)
        if not self.all:
            QMessageBox.warning(
                self, "تعذّر الجلب",
                "تعذّر الوصول إلى vpngate.net.\n"
                "حمّل ملف القائمة (CSV) من أي مكان/وسيلة ثم استخدم زر «استيراد CSV».")

    def import_csv(self):
        p, _ = QFileDialog.getOpenFileName(self, "اختر ملف CSV", str(Path.home()),
                                           "CSV (*.csv *.txt);;الكل (*)")
        if not p:
            return
        try:
            servers = parse_list(Path(p).read_text(encoding="utf-8", errors="replace"))
        except Exception as e:
            QMessageBox.warning(self, "خطأ", str(e))
            return
        if not servers:
            QMessageBox.warning(self, "خطأ", "لم أجد خوادم صالحة في الملف.")
            return
        self.set_servers(servers)
        self.log(f"تم استيراد {len(servers)} خادم من الملف.")

    def set_servers(self, servers):
        self.all = servers
        cur = self.cmb_country.currentData()
        self.cmb_country.blockSignals(True)
        self.cmb_country.clear()
        self.cmb_country.addItem("كل الدول", "")
        for cc, name in sorted({(s.cc, s.country) for s in servers}, key=lambda x: x[1]):
            self.cmb_country.addItem(f"{name} ({cc})", cc)
        idx = self.cmb_country.findData(cur)
        self.cmb_country.setCurrentIndex(max(idx, 0))
        self.cmb_country.blockSignals(False)
        self.populate()

    def populate(self, *_):
        cc = self.cmb_country.currentData()
        q = self.edt_search.text().strip().lower()
        only443 = self.chk_tcp.isChecked()
        self.view = [
            s for s in self.all
            if (not only443 or (s.proto == "tcp" and s.port == 443))
            and (not cc or s.cc == cc)
            and (not q or q in s.ip.lower() or q in s.country.lower() or q in s.host.lower())
        ]
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(self.view))
        for r, s in enumerate(self.view):
            first = QTableWidgetItem(f"{s.country} ({s.cc})")
            first.setData(Qt.UserRole, r)
            self.table.setItem(r, 0, first)
            ip = QTableWidgetItem(s.ip)
            ip.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(r, 1, ip)
            pr = QTableWidgetItem(s.proto.upper())
            pr.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(r, 2, pr)
            self.table.setItem(r, 3, NumItem(s.port))
            self.table.setItem(r, 4, NumItem(s.speed, f"{s.speed / 1e6:.1f}"))
            self.table.setItem(r, 5, NumItem(s.ping))
            self.table.setItem(r, 6, NumItem(s.sessions))
            self.table.setItem(r, 7, NumItem(s.score))
        self.table.setSortingEnabled(True)
        self.table.sortItems(4, Qt.DescendingOrder)
        if self.all and not self.view:
            self.lbl.setText("لا نتائج — جرّب إلغاء فلتر TCP 443")

    # ---- الاتصال
    def selected_server(self):
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return None
        item = self.table.item(rows[0].row(), 0)
        return self.view[item.data(Qt.UserRole)]

    def connect_selected(self):
        if self.active:
            return
        s = self.selected_server()
        if not s:
            QMessageBox.information(self, "تنبيه", "اختر خادماً من القائمة أولاً.")
            return
        self.backend = NMBackend(self) if self.cmb_backend.currentData() == "nm" \
            else DirectBackend(self)
        self.backend.log.connect(self.log)
        self.backend.state.connect(self.on_state)
        self.log(f"\n=== الاتصال بـ {s.ip} ({s.country}) {s.proto.upper()}:{s.port} ===")
        self.backend.start(s)

    def disconnect(self):
        if self.backend:
            self.backend.stop()

    def on_state(self, st):
        if st == "connecting":
            self.active = True
            self.lbl.setText("⏳ جارٍ الاتصال...")
            self.lbl.setStyleSheet("font-weight:bold;color:#d9a400;")
            self.btn_connect.setEnabled(False)
            self.btn_disc.setEnabled(True)
        elif st == "connected":
            self.active = True
            self.lbl.setText("✅ متصل")
            self.lbl.setStyleSheet("font-weight:bold;color:#1fa83a;")
            self.btn_connect.setEnabled(False)
            self.btn_disc.setEnabled(True)
        else:
            self.active = False
            self.lbl.setText("❌ فشل الاتصال" if st == "error" else "غير متصل")
            self.lbl.setStyleSheet("font-weight:bold;color:#c0392b;" if st == "error"
                                   else "font-weight:bold;")
            self.btn_connect.setEnabled(True)
            self.btn_disc.setEnabled(False)

    def closeEvent(self, e):
        if self.active and self.backend:
            self.backend.stop(wait=True)
        e.accept()


def main():
    app = QApplication(sys.argv)
    app.setLayoutDirection(Qt.RightToLeft)
    w = MainWindow()
    w.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
