# VPN Gate GUI — كسر الحجب بواجهة رسومية (Parrot OS / Debian)

برنامج يجلب قائمة خوادم **VPN Gate** العامة ويتصل بها بنقرة واحدة، بنفس الطريقة اليدوية
(استيراد ملف `.ovpn` بمنفذ **TCP 443** في NetworkManager) التي ظهرت في الصورة:
`vpngate_<IP>_tcp_443`.

## المزايا
- جلب القائمة تلقائياً + حفظ نسخة مخزّنة + استيراد CSV يدوياً إن كان الموقع محجوباً.
- فلتر «TCP 443 فقط» (مفعّل افتراضياً) لأنه أصعب في الحجب، وفلتر دولة وبحث.
- وضعان: **NetworkManager** (موصى به، يضبط DNS والمسارات) أو **OpenVPN مباشر** عبر pkexec.
- تنظيف ملفات الخوادم من توجيهات التنفيذ الخطرة (`up`, `down`, `plugin`…) قبل تشغيلها.
- بناء `.deb` سحابياً عبر GitHub Actions.

## التثبيت من GitHub
1. ارفع المجلد إلى مستودع GitHub (فرع `main`).
2. ادخل **Actions ▸ Build** وحمّل الحزمة من **Artifacts**، أو أنشئ وسماً لإصدار تلقائي:
   ```bash
   git tag v1.0.0 && git push origin v1.0.0
   ```
   فتجد ملف `.deb` في **Releases**.
3. على باروت:
   ```bash
   sudo apt install ./vpngate-gui_1.0.0_all.deb
   sudo apt install network-manager-openvpn network-manager-openvpn-gnome   # لوضع NetworkManager
   vpngate-gui
   ```

## التشغيل بدون تثبيت
```bash
sudo apt install python3-pyqt5 openvpn network-manager-openvpn
python3 vpngate_gui.py
```

## ملاحظات
- إذا كان `vpngate.net` نفسه محجوباً: حمّل القائمة عبر أي وسيلة واستخدم «استيراد CSV».
- خوادم VPN Gate يديرها متطوعون؛ لا تُدخل بيانات حساسة عبرها، وبعضها قد يتوقف في أي وقت.
- إن فشل خادم جرّب غيره (الأعلى سرعة وأقل جلسات غالباً أفضل).
