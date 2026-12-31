"""Word (.docx) report of the reduction proposals, in Arabic or English.

The program never changes a device: this report lists only the policies it PROPOSES to remove
or merge, why, how each proposal was verified, and what an administrator should weigh before
deciding. Pure Python (zipfile + XML), no extra dependency.
"""
from __future__ import annotations

import datetime as dt
import io
import zipfile
from typing import Dict, List
from xml.sax.saxutils import escape

TXT: Dict[str, Dict[str, str]] = {
    "title": {"en": "Policy removal proposals", "ar": "مقترحات إزالة السياسات"},
    "firewall": {"en": "Firewall", "ar": "الجدار"},
    "date": {"en": "Generated", "ar": "تاريخ الإعداد"},
    "notice": {"en": "This report contains proposals only. The program does not remove or change any policy; "
                     "the decision and its implementation belong to the firewall administrator.",
               "ar": "هذا التقرير مقترحات فقط. البرنامج لا يحذف أي سياسة ولا يغيّرها، والقرار والتنفيذ للمسؤول عن الجدار."},
    "summary": {"en": "Summary: {before} enabled policies; the program proposes {rm} removals and {mg} merges, "
                      "leaving {after}. The whole reduced policy was compared with the original: {final}.",
                "ar": "الملخص: {before} سياسة فعّالة؛ يقترح البرنامج إزالة {rm} ودمج {mg}، فيبقى {after}. "
                      "قورنت السياسة المخفَّضة كاملةً بالأصلية: {final}."},
    "final_equivalent": {"en": "same decision for every flow", "ar": "القرار نفسه لكل حركة"},
    "final_other": {"en": "see verification details", "ar": "انظر تفاصيل التحقق"},
    "final_none": {"en": "not run", "ar": "لم تُجرَ"},
    "g_remove_unreachable": {"en": "Policies that no traffic can reach", "ar": "سياسات لا تصل إليها أي حركة"},
    "w_remove_unreachable": {"en": "Earlier policies take every flow this policy matches, so it never decides anything.",
                             "ar": "سياسات قبلها تأخذ كل حركة تطابقها، فلا تقرر هذه السياسة شيئًا أبدًا."},
    "g_remove_redundant": {"en": "Redundant policies", "ar": "سياسات مكرَّرة"},
    "w_remove_redundant": {"en": "If removed, the flows it matches get the same decision from later policies (or from the implicit deny).",
                           "ar": "إن أُزيلت، تأخذ الحركات التي تطابقها القرار نفسه من سياسات بعدها (أو من الرفض الضمني)."},
    "g_merge": {"en": "Policies that can be merged", "ar": "سياسات يمكن دمجها"},
    "w_merge": {"en": "Two policies with the same action and settings that differ in one field can be written as one.",
                "ar": "سياستان لهما الإجراء والإعدادات نفسها وتختلفان في حقل واحد يمكن كتابتهما سياسةً واحدة."},
    "g_advisory": {"en": "Advisory: removal keeps every decision but loses a setting (administrator's judgement)",
                   "ar": "مقترحات استشارية: الإزالة لا تغيّر أي قرار لكنها تُفقد إعدادًا (يقدّره المسؤول)"},
    "w_advisory": {"en": "These policies are redundant for the allow/deny decision, but they carry settings (usually logging) "
                         "that the policy taking over does not have. They are not counted in the summary.",
                   "ar": "هذه السياسات مكرَّرة من حيث قرار القبول أو الرفض، لكنها تحمل إعدادات (غالبًا التسجيل) "
                         "لا تحملها السياسة التي تأخذ مكانها. ولا تُحسب في الملخص."},
    "advisory_line": {"en": "Advisory (not counted): {n}.", "ar": "مقترحات استشارية (غير محسوبة): {n}."},
    "col_n": {"en": "#", "ar": "#"},
    "col_policy": {"en": "Policy (ID and name)", "ar": "السياسة (الرقم والاسم)"},
    "col_path": {"en": "From → To", "ar": "من ← إلى"},
    "col_match": {"en": "Source / Destination / Service", "ar": "المصدر / الوجهة / الخدمة"},
    "col_check": {"en": "Verified by", "ar": "التحقق"},
    "col_note": {"en": "Note for the administrator", "ar": "ملاحظة للمسؤول"},
    "merge_into": {"en": "merge into #{a}", "ar": "دمج في #{a}"},
    "log_loss": {"en": "Logs its traffic (logtraffic {v}): removal loses these log entries.",
                 "ar": "تسجّل حركتها (logtraffic {v}): الإزالة تُفقد هذه السجلات."},
    "implicit": {"en": "The implicit deny takes over.", "ar": "يقوم الرفض الضمني بعملها."},
    "none": {"en": "The program found no policy to propose for removal or merge.",
             "ar": "لم يجد البرنامج سياسة يقترح إزالتها أو دمجها."},
    "method": {"en": "Verification: V1 exact comparison of the decision regions; V2 differential test on random flows; "
                     "V3 SMT proof (Z3). A proposal is listed only when all available checks agree that no decision changes. "
                     "Opaque policies (schedules, FQDN, geography, identities, ISDB, VIP) are never proposed.",
               "ar": "التحقق: V1 مقارنة دقيقة لمناطق القرار؛ V2 اختبار تفاضلي على حركات عشوائية؛ V3 برهان SMT ‏(Z3). "
                     "لا يُدرج مقترح إلا إذا اتفقت كل الفحوص المتاحة على أن أي قرار لا يتغيّر. "
                     "السياسات المعتمة (الجداول الزمنية وFQDN والجغرافيا والهويات وISDB وVIP) لا تُقترح أبدًا."},
}


def _t(key: str, lang: str, **kw) -> str:
    return TXT[key][lang].format(**kw)


def _run(text: str, rtl: bool, bold=False, size=22, color=None) -> str:
    props = ['<w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/>']
    if bold:
        props += ["<w:b/>", "<w:bCs/>"]
    if color:
        props.append(f'<w:color w:val="{color}"/>')
    props += [f'<w:sz w:val="{size}"/>', f'<w:szCs w:val="{size}"/>']
    if rtl:
        props.append("<w:rtl/>")
    return f'<w:r><w:rPr>{"".join(props)}</w:rPr><w:t xml:space="preserve">{escape(text)}</w:t></w:r>'


def _para(text: str, rtl: bool, bold=False, size=22, color=None, align=None, after=120, ltr_text=False) -> str:
    al = align or ("right" if rtl else "left")
    if rtl:
        al = {"right": "left", "left": "right"}.get(al, al)   # in a bidi paragraph 'left' is the reading start
        al = "both" if al == "both" else al
    ppr = (("<w:bidi/>" if rtl else "") + f'<w:spacing w:after="{after}"/>' + f'<w:jc w:val="{al}"/>')
    return f'<w:p><w:pPr>{ppr}</w:pPr>{_run(text, rtl and not ltr_text, bold, size, color)}</w:p>'


def _cell(text: str, width: int, rtl: bool, head=False, ltr_text=False) -> str:
    shade = '<w:shd w:val="clear" w:color="auto" w:fill="D9E2F3"/>' if head else ""
    paras = "".join(_para(line, rtl and not ltr_text, bold=head, size=19, after=0,
                          align=("left" if ltr_text else None)) for line in (text.split("\n") or [""]))
    return (f'<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/>{shade}'
            f'<w:tcMar><w:top w:w="50" w:type="dxa"/><w:bottom w:w="50" w:type="dxa"/></w:tcMar></w:tcPr>{paras}</w:tc>')


def _table(head: List[str], rows: List[List[str]], widths: List[int], rtl: bool, ltr_cols=()) -> str:
    b = '<w:{0} w:val="single" w:sz="4" w:space="0" w:color="BFBFBF"/>'
    borders = "".join(b.format(x) for x in ("top", "left", "bottom", "right", "insideH", "insideV"))
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    out = [f'<w:tbl><w:tblPr>{"<w:bidiVisual/>" if rtl else ""}<w:tblW w:w="{sum(widths)}" w:type="dxa"/>'
           f'<w:tblBorders>{borders}</w:tblBorders><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>{grid}</w:tblGrid>']
    out.append('<w:tr><w:trPr><w:tblHeader/></w:trPr>' + "".join(_cell(h, w, rtl, head=True) for h, w in zip(head, widths)) + "</w:tr>")
    for r in rows:
        out.append('<w:tr><w:trPr><w:cantSplit/></w:trPr>' +
                   "".join(_cell(str(c), w, rtl, ltr_text=(i in ltr_cols)) for i, (c, w) in enumerate(zip(r, widths))) + "</w:tr>")
    out.append("</w:tbl>")
    return "".join(out)


def _attr(rule, key):
    for k, v in rule.attrs:
        if k == key:
            return " ".join(v)
    return ""


def proposals_docx(fw_name: str, ps, reduction: dict, lang: str = "en") -> bytes:
    lang = "ar" if lang == "ar" else "en"
    rtl = lang == "ar"
    byid = {r.id: r for r in ps.all_rules}
    acc = [x for x in reduction.get("results", []) if x.status == "accepted"]
    fin = reduction.get("final")
    final = _t("final_none", lang) if not fin else (
        _t("final_equivalent", lang) if fin.get("verdict") == "equivalent" else _t("final_other", lang))
    body = [
        _para(_t("title", lang), rtl, bold=True, size=32, align="center"),
        _para(f'{_t("firewall", lang)}: {fw_name}    ·    {_t("date", lang)}: {dt.date.today().isoformat()}', rtl, size=20, align="center", color="595959"),
        _para(_t("notice", lang), rtl, bold=True, color="C00000"),
        _para(_t("summary", lang, before=reduction.get("n_before", "?"), after=reduction.get("n_after", "?"),
                 rm=reduction.get("removed", 0), mg=reduction.get("merged", 0), final=final), rtl),
    ]
    if not acc:
        body.append(_para(_t("none", lang), rtl))
    widths = [450, 2250, 2000, 2250, 1150, 1806]
    head = [_t(k, lang) for k in ("col_n", "col_policy", "col_path", "col_match", "col_check", "col_note")]
    adv = [x for x in reduction.get("results", []) if x.status == "advisory"]
    if adv:
        body.append(_para(_t("advisory_line", lang, n=len(adv)), rtl, size=20))
    for typ in ("remove_unreachable", "remove_redundant", "merge", "advisory"):
        items = adv if typ == "advisory" else [x for x in acc if x.proposal.type == typ]
        if not items:
            continue
        body.append(_para(f'{_t("g_" + typ, lang)} ({len(items)})', rtl, bold=True, size=26, after=60))
        body.append(_para(_t("w_" + typ, lang), rtl, size=20))
        rows = []
        for i, x in enumerate(items, 1):
            p = x.proposal
            v = x.verification or {}
            if typ == "advisory":
                v = {}
            chk = ("exact detector" if lang == "en" else "كشف دقيق") if typ == "advisory" else " ".join(k for k, ok in (("V1", (v.get("v1") or {}).get("ok")), ("V2", (v.get("v2") or {}).get("ok")),
                                          ("V3", (v.get("v3") or {}).get("status") == "equivalent")) if ok) or "-"
            rid = p.rule_ids[-1] if p.type == "merge" else p.rule_ids[0]
            r = byid.get(rid)
            if r is None:
                continue
            raw = r.raw
            path = f'{" ".join(raw.get("srcintf", []))} → {" ".join(raw.get("dstintf", []))}'
            match = f'{" ".join(raw.get("srcaddr", []))}\n{" ".join(raw.get("dstaddr", []))}\n{" ".join(raw.get("service", []))}'
            notes = []
            if typ == "merge":
                notes.append(_t("merge_into", lang, a=p.rule_ids[0]))
            if typ == "advisory" and p.note == "implicit-deny":
                notes.append(_t("implicit", lang))
            if p.note == "implicit-deny" or (typ == "remove_redundant" and r.action == "deny" and not getattr(x, "takeover", None)):
                pass
            lt = _attr(r, "logtraffic")
            if lt and lt != "disable" and typ != "merge":
                notes.append(_t("log_loss", lang, v=lt))
            rows.append([str(i), f"#{r.id}  {r.name or ''}  ({r.action})", path, match, chk, "\n".join(notes) or "-"])
        body.append(_table(head, rows, widths, rtl, ltr_cols=(1, 2, 3, 4)))
        body.append(_para(" ", rtl))
    body.append(_para(_t("method", lang), rtl, size=18, color="595959"))
    sect = ('<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
            '<w:pgMar w:top="1134" w:right="1000" w:bottom="1134" w:left="1000" w:header="708" w:footer="708" w:gutter="0"/>'
            + ("<w:bidi/>" if rtl else "") + "</w:sectPr>")
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
           f'<w:body>{"".join(body)}{sect}</w:body></w:document>')
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
          '</Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '</Relationships>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", rels)
        z.writestr("word/document.xml", doc)
    return buf.getvalue()
