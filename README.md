# FWReduce — verified FortiGate policy reduction (read-only)

Bilingual (Arabic/English, RTL) interactive program that implements the thesis methodology end to end:
data intake → exact anomaly detection → evidence-based classification → ranking → verified reduction → experiments E1–E6 → report.

## Run
```
pip install -r requirements.txt     # numpy, scipy; z3-solver is optional (enables V3)
python3 run.py                       # or run.sh / run.bat ; opens http://127.0.0.1:8765
```
Python 3.10+ (developed on 3.13). The UI is offline (no CDN). Language and theme switch from the side bar.

## Typical session
1. **Data**: drop `.conf` backups (or "Demo" on the home page for three random firewalls 20/17/14), add dated backups and a hits CSV, or **generate** random policies (seed, size, overlap, opaque share, anomaly rates, backups, window).
2. **Anomalies**: exact cumulative detection vs the pairwise baseline; policy map; findings with regions.
3. **Evidence & decision**: Table 4 classification, security requirements, ranking `P = w·R + (1−w)·U`.
4. **Reduce & verify**: removals/merges accepted only if V1 (exact), V2 (differential) and V3 (Z3) agree; review-only change plan.
5. **Experiments**: E1 model vs device, E2 exact vs pairwise, E3 classification, E4 reduction + fault injection, E5 ranking, E6 case study.
6. **Report**: HTML download.

`samples/` holds three random example firewalls (`*.conf`) and matching hit CSVs.

## Design rules
* **Read-only.** The program never writes to a device. The change plan is text for manual review.
* Secrets (passwords, keys, certificates) are removed from imported text before it is stored.
* Opaque rules (schedules, identities, FQDN, geography, VIP, IPsec, source-port services, unknown objects) are reported as uncertain and never removed automatically.
* Two sources, one model: `.conf` backup (primary, offline) or read-only REST (`GET` only).

## Honest limits
* Results on generated policies test the **program**, not firewalls in the field.
* E1 "simulated device" re-parses the exported text; it is a self-check only. A real E1 result needs device answers (CSV from policy lookups, or REST).
* The REST policy-lookup parameters are **unverified** (the CLI lookup `diagnose firewall iprope lookup` was verified on FortiGate-30G, FortiOS 7.6.7, build 3704; see `device.parse_cli_lookup`) and configurable in `fwreduce/device.py`.
* The `.conf` parser was tested on generated exports and hand-written text, not on a large corpus of real backups. Unsupported syntax is reported as opaque/unresolved rather than guessed; check the first real file you load.
* A proposal can be refused when an earlier accepted change alters what it relied on; the verifier shows a counter-example flow. The whole reduced policy is compared with the original at the end.
* Pure Python: very large policies (thousands of rules) take minutes for the exact analysis.
* Without `z3-solver`, V3 is skipped and the UI says so; V1 and V2 still run.

## Tests
`python3 -m unittest tests.test_core` (12 tests: algebra, parser round trip, exact detector vs exhaustive enumeration, reduction equivalence by enumeration, verifier fault detection, evidence rules, scoring, experiments, HTTP API).

## Layout
`fwreduce/` intervals, model, confparse, generator, detect, probes, verify, reduce, evidence, scoring, stats, device, experiments, server, `static/` (UI). 

---

# FWReduce — تخفيض سياسات FortiGate بالتحقق (للقراءة فقط)

برنامج تفاعلي ثنائي اللغة (عربي/إنجليزي، RTL) ينفّذ منهجية الرسالة من البداية إلى النهاية:
إدخال البيانات ← كشف دقيق للشذوذ ← تصنيف بالأدلة ← ترتيب ← تخفيض مُتحقَّق ← تجارب E1–E6 ← تقرير.

## التشغيل
```
pip install -r requirements.txt     # numpy وscipy؛ z3-solver اختياري (يفعّل V3)
python3 run.py                       # أو run.sh / run.bat ؛ يفتح http://127.0.0.1:8765
```
يعمل دون إنترنت. تبديل اللغة والمظهر من الشريط الجانبي.

## جلسة نموذجية
1. **البيانات**: أسقط ملفات `.conf` (أو «عرض تجريبي» في الرئيسية لثلاثة جدران عشوائية 20/17/14)، وأضف نسخًا مؤرَّخة وملف عدّادات، أو **ولّد** سياسات عشوائية بمعاملاتك.
2. **الشذوذات**: كشف تراكمي دقيق مقابل الأساس الثنائي، وخريطة السياسة.
3. **الأدلة والقرار**: تصنيف الجدول 4 والمتطلبات والترتيب `P = w·R + (1−w)·U`.
4. **التخفيض والتحقق**: لا يُقبل حذف أو دمج إلا باتفاق V1 (دقيق) وV2 (تفاضلي) وV3 (Z3)؛ والخطة نص للمراجعة فقط.
5. **التجارب**: E1 إلى E6.
6. **التقرير**: تنزيل HTML.

## قواعد التصميم والحدود
* **للقراءة فقط**: لا يكتب البرنامج على أي جهاز.
* تُحذف الأسرار من النص المستورد قبل تخزينه.
* القواعد المعتمة تُعلَن غير مؤكَّدة ولا تُحذف تلقائيًا.
* النتائج على السياسات المُولَّدة تختبر **البرنامج** لا الجدران الفعلية.
* «الجهاز المحاكى» في E1 فحص ذاتي فقط؛ النتيجة الحقيقية تحتاج إجابات من الجهاز (CSV أو REST).
* معاملات REST للاستعلام عن السياسة **غير مُتحقَّق منها**؛ أما أمر CLI ‏`diagnose firewall iprope lookup` فتُحقِّق على FortiGate-30G بإصدار 7.6.7 (البناء 3704).
* المحلِّل لم يُجرَّب على مجموعة كبيرة من نسخ حقيقية؛ أي صيغة غير مدعومة تُعلَن معتمة/غير محلولة، فافحص أول ملف حقيقي تحمّله.
* بدون `z3-solver` يُتخطّى V3 مع إشعار، ويبقى V1 وV2.
