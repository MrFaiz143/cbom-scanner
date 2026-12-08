"""
Report HTML - Client-facing Quantum-Readiness Assessment Report (v1.1.0)

Single-file HTML, koi external resource nahi (fonts/JS/CSS sab inline).
A4 print-ready: browser me Ctrl+P -> "Save as PDF" (Headers and footers OFF).

Input: scan result dict ('findings' list ke saath; network scan ho to 'services' bhi).
Branding: "Master's Mind Technologies" (BRAND_NAME badalne ke liye neeche constant dekho).

v1.1.0 Changes:
- Document control table, scope & methodology, priority legend, references
- Network scan ho to "Cryptographic inventory" (TLS version, cipher suite, certificate, key)
  aur data-driven observations (TLS 1.3, expiry, weak key size, private key files)
- Urgency ab context-aware: TLS/SSH/JWT me RSA authentication/signature ke liye hota hai
  (harvest-now-decrypt-later key exchange ka risk nahi) -> Medium; key exchange -> High
- Labels: "Fix now" -> "Immediate"; roadmap me indicative timeframes
- Print me har page pe "Page X of Y" + report ID (Chrome); cover pe nahi
- Optional 'reference' (PO / authorisation no.) cover aur document control me
"""

import html
import os
import re
import sys
import uuid
import warnings
from collections import Counter, defaultdict
from datetime import datetime

# config / cbom_generator same folder me hain
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        from config import PQC_REPLACEMENTS, APP_NAME, APP_VERSION
except Exception:
    PQC_REPLACEMENTS = {}
    APP_NAME = "CBOM Scanner"
    APP_VERSION = ""

try:
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        from cbom_generator import get_category
except Exception:
    def get_category(finding):
        return finding.get('category') or 'configuration'


# ============================================================
# BRANDING
# ============================================================
BRAND_NAME = "Master's Mind Technologies"
# Contact line (email / phone / website) - environment variable se, khali ho to dikhegi nahi
BRAND_CONTACT = os.getenv("CBOM_REPORT_CONTACT", "")

REPORT_VERSION = "1.0"
MAX_ROWS_PER_GROUP = 25   # detailed findings me ek group ke max rows
TOP_LOCATIONS = 10        # "most affected" table me kitne rows

# Sabse urgent pehle
URGENCY_ORDER = ['FIX_NOW', 'HIGH', 'MEDIUM']
URGENCY_META = {
    'FIX_NOW': ('Immediate', '#5925dc'),
    'HIGH': ('High', '#b42318'),
    'MEDIUM': ('Medium', '#b54708'),
}
CATEGORY_LABELS = {
    'quantum_vulnerable': 'Quantum-vulnerable',
    'weak_classical': 'Weak / deprecated',
    'configuration': 'Configuration',
}

_esc = html.escape

# ---------- context-aware urgency ----------
# TLS cipher suite me ECDHE-/DHE- (ephemeral key exchange) ho to RSA authentication ke liye hai
_EPHEMERAL_KX = re.compile(r'(?<![a-z0-9])(ecdhe|dhe)[-_]', re.I)
# Certificate / SSH key / JWT signature = authentication ya signature use
_AUTH_HINT = re.compile(r'public key|certificate|ssh-rsa|["\'](rs|ps)(256|384|512)["\']', re.I)
_PRIVATE_KEY = re.compile(r'BEGIN [A-Z ]*PRIVATE KEY')


_CSS = """
:root { --ink:#101828; --muted:#475467; --line:#d0d5dd; --soft:#f2f4f7; --brand:#0b3a6f; --accent:#1570ef; }
* { box-sizing: border-box; }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body { margin:0; color:var(--ink); background:#fff; line-height:1.5;
       font-family: "Segoe UI", Roboto, Helvetica, Arial, sans-serif; font-size:14px; }
.page { max-width: 880px; margin: 0 auto; padding: 28px 24px 40px; }
h1 { font-size: 36px; line-height:1.12; margin: 0 0 8px; color: var(--brand); letter-spacing: -0.5px; }
h2 { font-size: 20px; margin: 34px 0 10px; padding-bottom: 6px; border-bottom: 2px solid var(--brand);
     color: var(--brand); break-after: avoid; }
h3 { font-size: 15px; margin: 20px 0 6px; break-after: avoid; }
p { margin: 6px 0; }
.muted { color: var(--muted); }
.small { font-size: 12px; }
.cover { min-height: 90vh; display:flex; flex-direction:column; justify-content:space-between;
         border-left: 8px solid var(--brand); padding-left: 28px; }
.cover .brand { font-size: 18px; font-weight: 700; letter-spacing: .3px; color: var(--brand); }
.cover .tag { display:inline-block; margin-top: 14px; padding: 3px 12px; border:1.5px solid var(--brand);
              color: var(--brand); border-radius: 999px; font-size: 12px; font-weight: 600; letter-spacing: .5px; }
.cover dl { display:grid; grid-template-columns: 150px 1fr; gap: 6px 14px; margin: 26px 0; }
.cover dt { color: var(--muted); }
.cover dd { margin: 0; font-weight: 600; word-break: break-word; }
.conf { border:1px solid var(--line); background: var(--soft); padding: 10px 12px; border-radius: 6px; }
.cards { display:grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 12px 0; }
.card { border:1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
.card .n { font-size: 26px; font-weight: 700; line-height: 1.1; }
.card .l { font-size: 12px; color: var(--muted); }
.bar { display:flex; height: 14px; border-radius: 7px; overflow:hidden; background: var(--soft); margin: 8px 0 4px; }
.bar span { display:block; height:100%; }
.legend { font-size: 12px; color: var(--muted); }
.assess { display:flex; align-items:center; gap: 12px; border:1px solid var(--line); border-radius: 8px;
          padding: 10px 14px; margin: 10px 0; background: var(--soft); }
.pill { display:inline-block; border-radius: 999px; padding: 3px 14px; font-weight: 700; font-size: 13px; color:#fff; white-space: nowrap; }
table { width:100%; border-collapse: collapse; margin: 8px 0 14px; font-size: 13px; }
thead { display: table-header-group; }
th, td { text-align:left; vertical-align: top; padding: 7px 8px; border-bottom: 1px solid var(--line); }
th { background: var(--soft); font-size: 11.5px; text-transform: uppercase; letter-spacing: .4px; color: var(--muted); }
tr { break-inside: avoid; }
table.compact { font-size: 12px; }
table.keep { break-inside: avoid; }
table.compact th, table.compact td { padding: 6px 6px; }
table.kv th { width: 190px; text-transform: none; font-size: 13px; letter-spacing: 0; background: var(--soft); color: var(--ink); }
code, .mono { font-family: Consolas, "Courier New", monospace; font-size: 12px; word-break: break-all; }
.badge { display:inline-block; border:1.5px solid; border-radius: 999px; padding: 1px 9px; font-size: 12px; font-weight: 600; white-space: nowrap; }
.role { color: var(--muted); font-weight: 400; font-size: 12px; }
.obs { border:1px solid var(--line); border-left: 5px solid var(--accent); border-radius: 6px; padding: 8px 12px; margin: 8px 0; break-inside: avoid; }
.obs.warn { border-left-color: #b54708; }
.obs.good { border-left-color: #067647; }
.obs .t { font-weight: 700; }
.phase { border:1px solid var(--line); border-left: 5px solid var(--brand); border-radius: 6px; padding: 10px 14px; margin: 10px 0; break-inside: avoid; }
.phase h3 { margin: 0 0 4px; }
.phase .when { font-weight: 400; color: var(--muted); font-size: 12px; }
.note { border:1px solid var(--line); background: var(--soft); border-radius: 6px; padding: 10px 14px; margin: 10px 0; font-size: 13px; break-inside: avoid; }
ul { margin: 6px 0 6px 20px; padding: 0; }
ol.refs { margin: 6px 0 6px 20px; padding: 0; font-size: 13px; }
.footer { margin-top: 36px; padding-top: 10px; border-top: 1px solid var(--line); font-size: 12px; color: var(--muted); }
.btn { position: fixed; top: 12px; right: 12px; background: var(--brand); color:#fff; border:0; border-radius: 6px;
       padding: 8px 14px; font-size: 13px; cursor: pointer; }
@media (max-width: 640px) { .cards { grid-template-columns: repeat(2, 1fr); } .cover dl { grid-template-columns: 1fr; } }
@media print {
  .btn { display: none; }
  .page { max-width: none; padding: 0; }
  .cover { page-break-after: always; min-height: 0; height: 243mm; }
  h2 { page-break-after: avoid; }
}
@page { size: A4; margin: 16mm 14mm 18mm 14mm;
  @bottom-left { content: "__FOOTER_LEFT__"; font: 9px "Segoe UI", Arial, sans-serif; color: #667085; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 9px "Segoe UI", Arial, sans-serif; color: #667085; }
}
@page :first { @bottom-left { content: ""; } @bottom-right { content: ""; } }
"""


def _css_string(text):
    """CSS string literal ke liye escape."""
    return str(text).replace('\\', '\\\\').replace('"', '\\"').replace('\n', ' ')


def _short_path(location, folder):
    """Client ko poora local path nahi, scan-root ke relative path dikhao."""
    location = str(location)
    if folder and location.startswith(folder):
        rel = location[len(folder):].lstrip('/\\')
        if rel:
            return rel
    return location


def _badge(urgency):
    label, color = URGENCY_META.get(urgency, ('Review', '#475467'))
    return f'<span class="badge" style="color:{color};border-color:{color}">{_esc(label)}</span>'


def _urgency_for(finding, algo):
    return (finding.get('migration_urgency')
            or PQC_REPLACEMENTS.get(algo, {}).get('urgency')
            or 'REVIEW')


def _adjust_urgency(algo, urgency, context, source):
    """
    RSA ka default urgency HIGH hai (key transport/encryption ho sakta hai). Lekin TLS cipher suite
    (ECDHE-RSA), certificate, SSH key ya JWT signature me RSA sirf authentication/signature ke liye
    hota hai - wahan harvest-now-decrypt-later ka risk nahi, isliye MEDIUM.
    Returns (urgency, role).
    """
    if algo == 'RSA' and urgency == 'HIGH':
        text = f"{context} {source}"
        if _EPHEMERAL_KX.search(text) or _AUTH_HINT.search(text):
            return 'MEDIUM', 'authentication / signature'
    return urgency, ''


def _build_rows(scan_results):
    """Har finding ko report-friendly row me badlo."""
    folder = scan_results.get('folder') or ''
    rows = []
    for f in scan_results.get('findings', []):
        algo = str(f.get('algorithm', 'Unknown'))
        location = f.get('file') or f.get('source') or 'network'
        line = f.get('line')
        context = str(f.get('context', ''))[:140]
        urgency, role = _adjust_urgency(algo, _urgency_for(f, algo), context, str(f.get('source') or ''))
        rows.append({
            'algo': algo,
            'category': get_category(f),
            'urgency': urgency,
            'role': role,
            'location': _short_path(location, folder),
            'line': line if isinstance(line, int) and line > 0 else None,
            'context': context,
            'private_key': bool(_PRIVATE_KEY.search(context)),
        })
    return rows


def _name_of(value):
    """certificate subject/issuer dict (CN) ya string se naam nikalo."""
    if isinstance(value, dict):
        return str(value.get('CN') or '-')
    return str(value) if value else '-'


def _service_rows(scan_results):
    """Network services ko inventory rows me badlo."""
    out = []
    for s in scan_results.get('services') or []:
        if not isinstance(s, dict):
            continue
        cert = s.get('certificate') if isinstance(s.get('certificate'), dict) else {}
        pk = cert.get('public_key') if isinstance(cert.get('public_key'), dict) else {}
        cipher = s.get('cipher_suite')
        if isinstance(cipher, (list, tuple)):
            cipher = cipher[0] if cipher else None
        bits = pk.get('bits')
        out.append({
            'endpoint': str(s.get('target') or s.get('host') or '-'),
            'protocol': str(s.get('protocol') or '-'),
            'tls': str(s.get('tls_version') or '-'),
            'cipher': str(cipher or '-'),
            'subject': _name_of(cert.get('subject')),
            'issuer': _name_of(cert.get('issuer')),
            'key': f"{pk.get('type')}-{bits if bits else '?'}" if pk.get('type') else '-',
            'key_type': str(pk.get('type') or ''),
            'key_bits': bits if isinstance(bits, int) else None,
            'not_after': str(cert.get('not_after') or '-'),
            'expiry': str(cert.get('expiry_status') or '-'),
        })
    return out


def _observations(services, rows):
    """Data-driven observations: list of (kind, title, text_html). kind = warn / info / good."""
    obs = []

    tls_services = [s for s in services if s['tls'] not in ('-', '')]
    old_tls = [s for s in tls_services if '1.3' not in s['tls']]
    if old_tls:
        names = ", ".join(_esc(s['endpoint']) + f" ({_esc(s['tls'])})" for s in old_tls[:5])
        more = f" and {len(old_tls) - 5} more" if len(old_tls) > 5 else ""
        obs.append(('warn', f"{len(old_tls)} endpoint(s) below TLS 1.3",
                    f"{names}{more}. Hybrid post-quantum key exchange for TLS is defined for TLS 1.3, so "
                    "enabling TLS 1.3 is the first technical step towards post-quantum key exchange "
                    "(and is good practice on its own)."))
    elif tls_services:
        obs.append(('good', "All observed TLS endpoints use TLS 1.3",
                    "This is the prerequisite for hybrid post-quantum key exchange. Ask your server / CDN "
                    "vendor when a hybrid group (for example X25519MLKEM768) can be enabled."))

    expiring = [s for s in services if 'EXPIR' in s['expiry'].upper()]
    if expiring:
        names = ", ".join(_esc(s['endpoint']) + f" ({_esc(s['expiry'])})" for s in expiring[:5])
        obs.append(('warn', f"{len(expiring)} certificate(s) expired or expiring soon", names + "."))

    small_rsa = [s for s in services if s['key_type'].upper() == 'RSA' and s['key_bits'] and s['key_bits'] < 2048]
    if small_rsa:
        names = ", ".join(_esc(s['endpoint']) + f" ({_esc(s['key'])})" for s in small_rsa[:5])
        obs.append(('warn', "RSA keys below 2048 bits",
                    names + ". These are weak today, independent of quantum computing. Replace them first."))

    pk_rows = [r for r in rows if r['private_key']]
    if pk_rows:
        locs = ", ".join(_esc(r['location']) for r in pk_rows[:5])
        more = f" and {len(pk_rows) - 5} more" if len(pk_rows) > 5 else ""
        obs.append(('warn', f"Private key material appears in {len(pk_rows)} scanned location(s)",
                    f"{locs}{more}. Keys stored in files or source control should be removed and rotated; "
                    "this is a secrets-management issue regardless of quantum risk."))
    return obs


def _urgency_sort_key(urgency):
    return URGENCY_ORDER.index(urgency) if urgency in URGENCY_ORDER else len(URGENCY_ORDER)


def generate_html_report(scan_results, client_name="Client", scope_label=None,
                         output_path=None, report_date=None, reference=None):
    """
    Client-ready HTML report banao.

    Args:
        scan_results (dict): scan ka result ('findings' list; network scan ho to 'services' bhi)
        client_name (str): client/company ka naam (cover page pe)
        scope_label (str): kya scan hua (default: scan folder / host)
        output_path (str): HTML file ka path (optional)
        report_date (str): report ki date (default: aaj)
        reference (str): PO / authorisation reference (optional)

    Returns:
        str: poora HTML
    """
    rows = _build_rows(scan_results)
    services = _service_rows(scan_results)
    total = len(rows)
    urgency_counts = Counter(r['urgency'] for r in rows)
    category_counts = Counter(r['category'] for r in rows)
    locations = {r['location'] for r in rows}

    scope = scope_label or scan_results.get('folder') or scan_results.get('host') or 'Not specified'
    today = report_date or datetime.now().strftime('%d %B %Y')
    # 'scan_time_display' ho (jaise web app se IST label ke saath) to wahi dikhao
    scan_time = scan_results.get('scan_time_display') or (
        str(scan_results.get('scan_time') or '')[:19].replace('T', ' ') or 'N/A')
    report_id = f"MMT-QRA-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:4].upper()}"
    tool = f"{APP_NAME} {APP_VERSION}".strip()
    reference = (reference or '').strip()[:80]

    # (algo, urgency, role) groups
    groups = defaultdict(list)
    for r in rows:
        groups[(r['algo'], r['urgency'], r['role'])].append(r)
    group_order = sorted(groups, key=lambda g: (_urgency_sort_key(g[1]), -len(groups[g]), g[0], g[2]))

    sec = [0]

    def h2(title):
        sec[0] += 1
        return f"<h2>{sec[0]}. {_esc(title)}</h2>"

    p = []
    p.append("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">")
    p.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    p.append(f"<title>Quantum-Readiness Assessment - {_esc(client_name)}</title>")
    footer_left = f"{BRAND_NAME} | {report_id} | Confidential"
    p.append("<style>" + _CSS.replace("__FOOTER_LEFT__", _css_string(footer_left)) + "</style></head><body>")
    p.append("<button class=\"btn\" onclick=\"window.print()\">Print / Save as PDF</button>")
    p.append("<div class=\"page\">")

    # ---------- COVER ----------
    p.append("<section class=\"cover\"><div>")
    p.append(f"<div class=\"brand\">{_esc(BRAND_NAME)}</div>")
    p.append("<div style=\"height:90px\"></div>")
    p.append("<h1>Quantum-Readiness<br>Assessment Report</h1>")
    p.append("<p class=\"muted\">Cryptographic inventory (CBOM) and post-quantum migration guidance</p>")
    p.append("<span class=\"tag\">CONFIDENTIAL</span>")
    p.append("<dl>")
    p.append(f"<dt>Prepared for</dt><dd>{_esc(client_name)}</dd>")
    p.append(f"<dt>Scope</dt><dd>{_esc(scope)}</dd>")
    if reference:
        p.append(f"<dt>Reference</dt><dd>{_esc(reference)}</dd>")
    p.append(f"<dt>Scan date</dt><dd>{_esc(scan_time)}</dd>")
    p.append(f"<dt>Report date</dt><dd>{_esc(today)}</dd>")
    p.append(f"<dt>Report ID</dt><dd>{_esc(report_id)}</dd>")
    p.append(f"<dt>Prepared by</dt><dd>{_esc(BRAND_NAME)}</dd>")
    p.append("</dl></div>")
    p.append("<div class=\"conf small\"><strong>Confidential.</strong> This report is intended only for "
             f"{_esc(client_name)}. It describes cryptographic usage found in the authorised scope and "
             "must not be shared with third parties without permission.</div>")
    p.append("</section>")

    # ---------- DOCUMENT CONTROL ----------
    p.append("<h2 style=\"margin-top:0\">Document control</h2>")
    p.append("<table class=\"kv\"><tbody>")
    p.append(f"<tr><th>Report ID</th><td>{_esc(report_id)}</td></tr>")
    p.append(f"<tr><th>Version</th><td>{_esc(REPORT_VERSION)}</td></tr>")
    p.append(f"<tr><th>Report date</th><td>{_esc(today)}</td></tr>")
    p.append(f"<tr><th>Classification</th><td>Confidential</td></tr>")
    if reference:
        p.append(f"<tr><th>Authorisation / PO reference</th><td>{_esc(reference)}</td></tr>")
    p.append(f"<tr><th>Prepared by</th><td>{_esc(BRAND_NAME)}</td></tr>")
    p.append(f"<tr><th>Assessment tool</th><td>{_esc(tool)}</td></tr>")
    p.append("</tbody></table>")

    # ---------- EXECUTIVE SUMMARY ----------
    p.append(h2("Executive summary"))
    q = category_counts.get('quantum_vulnerable', 0)
    w = category_counts.get('weak_classical', 0)
    if total == 0:
        p.append("<p>No quantum-vulnerable or weak cryptographic usage was detected in the scanned scope. "
                 "This does not prove that none exists: see the limitations section.</p>")
    else:
        p.append(f"<p>The assessment found <strong>{total}</strong> cryptographic findings across "
                 f"<strong>{len(locations)}</strong> location(s). <strong>{q}</strong> relate to public-key "
                 "cryptography that a future quantum computer could break, and "
                 f"<strong>{w}</strong> relate to algorithms that are already weak or deprecated today.</p>")

    if urgency_counts.get('FIX_NOW') or urgency_counts.get('HIGH'):
        posture, pcolor = "Action required", "#b42318"
    elif urgency_counts.get('MEDIUM'):
        posture, pcolor = "Planning required", "#b54708"
    elif total == 0:
        posture, pcolor = "No findings", "#067647"
    else:
        posture, pcolor = "Review", "#475467"
    p.append(f"<div class=\"assess\"><span class=\"pill\" style=\"background:{pcolor}\">{_esc(posture)}</span>"
             "<span class=\"small muted\">Overall posture, based on the highest priority finding. "
             "It is a technical indicator, not a risk score.</span></div>")

    p.append("<div class=\"cards\">")
    p.append(f"<div class=\"card\"><div class=\"n\">{total}</div><div class=\"l\">Total findings</div></div>")
    for u in URGENCY_ORDER:
        label, color = URGENCY_META[u]
        p.append(f"<div class=\"card\"><div class=\"n\" style=\"color:{color}\">{urgency_counts.get(u, 0)}</div>"
                 f"<div class=\"l\">{_esc(label)} priority</div></div>")
    p.append("</div>")

    if total:
        p.append("<div class=\"bar\">")
        for u in URGENCY_ORDER:
            n = urgency_counts.get(u, 0)
            if n:
                p.append(f"<span style=\"width:{n * 100.0 / total:.2f}%;background:{URGENCY_META[u][1]}\"></span>")
        other = total - sum(urgency_counts.get(u, 0) for u in URGENCY_ORDER)
        if other:
            p.append(f"<span style=\"width:{other * 100.0 / total:.2f}%;background:#98a2b3\"></span>")
        p.append("</div>")
        p.append("<div class=\"legend\">Share of findings by priority (Immediate / High / Medium).</div>")

        p.append("<h3>Key messages</h3><ul>")
        if urgency_counts.get('FIX_NOW'):
            p.append(f"<li><strong>{urgency_counts['FIX_NOW']} Immediate:</strong> algorithms that are already "
                     "weak or deprecated (for example MD5, SHA-1, DES, 3DES, RC4). This is not a quantum issue; "
                     "replace them now.</li>")
        if urgency_counts.get('HIGH'):
            p.append(f"<li><strong>{urgency_counts['HIGH']} High:</strong> key exchange and encryption "
                     "(for example ECDH, DH, RSA key transport) are exposed to &ldquo;harvest now, decrypt "
                     "later&rdquo;. Start migration planning here.</li>")
        if urgency_counts.get('MEDIUM'):
            p.append(f"<li><strong>{urgency_counts['MEDIUM']} Medium:</strong> digital signatures, certificates "
                     "and authentication. Migrate long-lived signing keys first; this depends on support from "
                     "CAs, vendors and libraries.</li>")
        p.append("</ul>")

    p.append("<h3>How to read the priorities</h3>")
    p.append("<table class=\"compact keep\"><thead><tr><th>Priority</th><th>Meaning</th></tr></thead><tbody>")
    p.append(f"<tr><td>{_badge('FIX_NOW')}</td><td>Algorithm is weak or deprecated today. Replace regardless of any "
             "quantum timeline.</td></tr>")
    p.append(f"<tr><td>{_badge('HIGH')}</td><td>Key exchange / encryption that protects data an attacker can record "
             "now and decrypt later. Plan hybrid post-quantum migration first.</td></tr>")
    p.append(f"<tr><td>{_badge('MEDIUM')}</td><td>Signatures, certificates and authentication. An attacker needs a "
             "quantum computer at the time of attack, so these follow key exchange.</td></tr>")
    p.append("</tbody></table>")
    p.append("<p class=\"small muted\">Priorities are technical. Adjust them using Mosca&rsquo;s inequality: if the "
             "time your data must stay confidential plus the time your migration needs is longer than the time "
             "until a capable quantum computer exists, you should already be migrating.</p>")

    # ---------- SCOPE & METHODOLOGY ----------
    p.append(h2("Scope and methodology"))
    p.append("<table class=\"kv\"><tbody>")
    p.append(f"<tr><th>Scope</th><td>{_esc(scope)}</td></tr>")
    p.append("<tr><th>Approach</th><td>Automated detection of cryptographic algorithms, keys and certificates "
             "using pattern-based analysis of files and/or an observed TLS handshake with authorised hosts.</td></tr>")
    p.append("<tr><th>Classification</th><td>Quantum-vulnerable (broken by Shor&rsquo;s algorithm: RSA, DSA, "
             "ECDSA, EdDSA, DH, ECDH, X25519) versus weak / deprecated (broken classically: MD5, SHA-1, DES, "
             "3DES, RC4). Symmetric algorithms such as AES-256 and hash functions such as SHA-2 / SHA-3 are not "
             "treated as quantum-vulnerable.</td></tr>")
    p.append("<tr><th>Output</th><td>This report and a machine-readable CBOM (CycloneDX 1.6 JSON), supplied "
             "separately.</td></tr>")
    p.append("</tbody></table>")

    # ---------- CRYPTOGRAPHIC INVENTORY (network scans) ----------
    if services:
        p.append(h2("Cryptographic inventory: observed TLS configuration"))
        p.append("<table class=\"compact\"><thead><tr><th>Endpoint</th><th>Protocol</th><th>Cipher suite</th>"
                 "<th>Certificate</th><th>Public key</th><th>Valid until</th></tr></thead><tbody>")
        for s in services:
            proto = s['protocol'] + (f" {s['tls']}" if s['tls'] not in ('-', '') and s['tls'] not in s['protocol'] else "")
            p.append("<tr>"
                     f"<td class=\"mono\">{_esc(s['endpoint'])}</td>"
                     f"<td>{_esc(proto)}</td>"
                     f"<td class=\"mono\">{_esc(s['cipher'])}</td>"
                     f"<td>{_esc(s['subject'])}<br><span class=\"muted small\">Issuer: {_esc(s['issuer'])}</span></td>"
                     f"<td>{_esc(s['key'])}</td>"
                     f"<td>{_esc(s['not_after'])}<br><span class=\"muted small\">{_esc(s['expiry'])}</span></td>"
                     "</tr>")
        p.append("</tbody></table>")

    # ---------- OBSERVATIONS ----------
    observations = _observations(services, rows)
    if observations:
        p.append(h2("Observations"))
        for kind, title, text in observations:
            p.append(f"<div class=\"obs {kind}\"><div class=\"t\">{_esc(title)}</div><div>{text}</div></div>")

    # ---------- FINDINGS BY ALGORITHM ----------
    p.append(h2("Findings by algorithm"))
    if group_order:
        p.append("<table><thead><tr><th>Algorithm</th><th>Category</th><th>Priority</th>"
                 "<th>Findings</th><th>Locations</th><th>Recommended replacement</th></tr></thead><tbody>")
        for g in group_order:
            algo, urgency, role = g
            items = groups[g]
            pqc = PQC_REPLACEMENTS.get(algo, {})
            repl = pqc.get('replacement', 'Manual review')
            std = pqc.get('standard', '')
            repl_html = _esc(repl) + (f"<br><span class=\"muted small\">{_esc(std)}</span>" if std else "")
            name_html = f"<strong>{_esc(algo)}</strong>" + (f"<br><span class=\"role\">{_esc(role)}</span>" if role else "")
            p.append("<tr>"
                     f"<td>{name_html}</td>"
                     f"<td>{_esc(CATEGORY_LABELS.get(items[0]['category'], items[0]['category']))}</td>"
                     f"<td>{_badge(urgency)}</td>"
                     f"<td>{len(items)}</td>"
                     f"<td>{len({i['location'] for i in items})}</td>"
                     f"<td>{repl_html}</td></tr>")
        p.append("</tbody></table>")
    else:
        p.append("<p class=\"muted\">No findings.</p>")

    # ---------- MOST AFFECTED LOCATIONS ----------
    if rows and len(locations) > 1:
        p.append(h2("Most affected locations"))
        loc_algos = defaultdict(Counter)
        for r in rows:
            loc_algos[r['location']][r['algo']] += 1
        ranked = sorted(loc_algos.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))[:TOP_LOCATIONS]
        p.append("<table><thead><tr><th>Location</th><th>Findings</th><th>Algorithms</th></tr></thead><tbody>")
        for loc, counter in ranked:
            algos = ", ".join(f"{a} ({n})" for a, n in counter.most_common())
            p.append(f"<tr><td class=\"mono\">{_esc(loc)}</td><td>{sum(counter.values())}</td>"
                     f"<td>{_esc(algos)}</td></tr>")
        p.append("</tbody></table>")

    # ---------- DETAILED FINDINGS ----------
    if rows:
        p.append(h2("Detailed findings"))
        p.append(f"<p class=\"muted small\">Up to {MAX_ROWS_PER_GROUP} entries per group are listed here. "
                 "Every occurrence is recorded in the CBOM supplied with this report.</p>")
        for g in group_order:
            algo, urgency, role = g
            items = groups[g]
            role_html = f" <span class=\"role\">{_esc(role)}</span>" if role else ""
            p.append(f"<h3>{_esc(algo)}{role_html} &nbsp;{_badge(urgency)}</h3>")
            p.append("<table><thead><tr><th>Location</th><th>Line</th><th>Evidence</th></tr></thead><tbody>")
            for r in items[:MAX_ROWS_PER_GROUP]:
                line = r['line'] if r['line'] else "-"
                p.append(f"<tr><td class=\"mono\">{_esc(r['location'])}</td><td>{line}</td>"
                         f"<td><code>{_esc(r['context'])}</code></td></tr>")
            if len(items) > MAX_ROWS_PER_GROUP:
                p.append(f"<tr><td colspan=\"3\" class=\"muted\">... and {len(items) - MAX_ROWS_PER_GROUP} "
                         "more (see CBOM).</td></tr>")
            p.append("</tbody></table>")

    # ---------- RECOMMENDATIONS & ROADMAP ----------
    p.append(h2("Recommendations and roadmap"))
    p.append("<p class=\"muted small\">Suggested order of work with indicative timeframes. Adjust them to your "
             "systems, vendors and risk appetite.</p>")
    step = 1
    if urgency_counts.get('FIX_NOW') or any(o[0] == 'warn' and 'below 2048' in o[1] for o in observations):
        p.append(f"<div class=\"phase\"><h3>Phase {step}: Fix weak cryptography <span class=\"when\">"
                 "Indicative: 0 to 3 months</span></h3>"
                 "<ul><li>Replace MD5, SHA-1, DES, 3DES, RC4 and RSA keys below 2048 bits with SHA-3 (or SHA-256 "
                 "and above), AES-256-GCM or ChaCha20-Poly1305, and stronger keys.</li>"
                 "<li>For password storage use Argon2, bcrypt or scrypt instead of plain hashes.</li></ul></div>")
        step += 1
    if any(o[0] == 'warn' and 'private key' in o[1].lower() for o in observations):
        p.append(f"<div class=\"phase\"><h3>Phase {step}: Remove exposed private keys <span class=\"when\">"
                 "Indicative: 0 to 1 month</span></h3>"
                 "<ul><li>Remove private keys from files and source control, rotate them, and move them to a "
                 "secrets manager or HSM.</li></ul></div>")
        step += 1
    if urgency_counts.get('HIGH') or any('below TLS 1.3' in o[1] for o in observations):
        p.append(f"<div class=\"phase\"><h3>Phase {step}: Protect key exchange and encryption <span class=\"when\">"
                 "Indicative: 3 to 12 months</span></h3>"
                 "<ul><li>Prioritise data that must stay confidential for many years.</li>"
                 "<li>Move services to TLS 1.3 and adopt hybrid key exchange (classical + ML-KEM, FIPS 203) in "
                 "TLS, VPN and SSH where supported.</li>"
                 "<li>Replace RSA key transport and Diffie-Hellman in application code with ML-KEM based "
                 "designs.</li></ul></div>")
        step += 1
    if urgency_counts.get('MEDIUM'):
        p.append(f"<div class=\"phase\"><h3>Phase {step}: Plan signature and certificate migration <span "
                 "class=\"when\">Indicative: 12 to 36 months</span></h3>"
                 "<ul><li>Inventory long-lived signing keys, code-signing keys and certificates.</li>"
                 "<li>Plan migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); confirm CA, HSM and vendor "
                 "support first.</li></ul></div>")
        step += 1
    p.append(f"<div class=\"phase\"><h3>Phase {step}: Build crypto-agility and governance <span class=\"when\">"
             "Ongoing</span></h3>"
             "<ul><li>Keep a living cryptographic inventory (CBOM) and re-scan regularly, for example every "
             "quarter and after major releases.</li>"
             "<li>Wrap cryptography behind a small internal interface so algorithms can be swapped without "
             "rewriting applications.</li>"
             "<li>Ask software vendors for their CBOM and post-quantum roadmap.</li></ul></div>")
    p.append("<div class=\"note\"><strong>Standards context.</strong> NIST finalised IR 8547 in October 2026. It "
             "deprecates quantum-vulnerable public-key algorithms such as RSA, ECDSA, EdDSA, DH and ECDH after "
             "2030 and disallows them after 2035 under NIST standards and guidelines, and it puts key "
             "establishment first because of harvest-now-decrypt-later. Hybrid approaches (classical plus "
             "post-quantum) are accommodated. Confirm current guidance when you plan.</div>")

    # ---------- LIMITATIONS ----------
    p.append(h2("Limitations and assumptions"))
    p.append("<ul>")
    p.append("<li>Findings come from automated analysis of the files provided and/or an observed TLS handshake "
             "with hosts you authorised. Results can include false positives and false negatives.</li>")
    p.append("<li>Cryptography inside compiled binaries, obfuscated code, third-party services or runtime-only "
             "configuration is not visible to this scan.</li>")
    p.append("<li>The scan does not test whether a server already supports hybrid post-quantum key exchange. "
             "Confirm this with your server or CDN vendor.</li>")
    p.append("<li>RSA and ECDSA in certificates, SSH keys and signatures are rated Medium because they protect "
             "authentication, not recorded traffic. Actual risk depends on key lifetime, data sensitivity and "
             "how the key is used.</li>")
    p.append("<li>This is an assessment, not a certification that a system is quantum-safe.</li>")
    p.append("</ul>")

    # ---------- REFERENCES ----------
    p.append(h2("References"))
    p.append("<ol class=\"refs\">")
    p.append("<li>NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), August 2024.</li>")
    p.append("<li>NIST IR 8547, <em>Transition to Post-Quantum Cryptography Standards</em> (final, "
             "27 October 2026).</li>")
    p.append("<li>CERT-In, <em>Technical Guidelines on SBOM, QBOM &amp; CBOM, AIBOM and HBOM</em>, "
             "Version 2.0, 9 July 2025.</li>")
    p.append("<li>CycloneDX Bill of Materials specification, version 1.6 (cryptographic asset support).</li>")
    p.append("<li>IETF TLS working group: hybrid ECDHE and ML-KEM key agreement for TLS 1.3.</li>")
    p.append("</ol>")

    # ---------- FOOTER ----------
    contact = f" | {_esc(BRAND_CONTACT)}" if BRAND_CONTACT else ""
    p.append(f"<div class=\"footer\">{_esc(BRAND_NAME)}{contact}<br>"
             f"Report {_esc(report_id)} | Confidential | Prepared for {_esc(client_name)}</div>")
    p.append("</div></body></html>")

    result = "\n".join(p)

    if output_path:
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(result)
        print(f"[INFO] HTML report saved to: {output_path}")

    return result


if __name__ == "__main__":
    sample = {
        'scan_time': datetime.now().isoformat(),
        'folder': 'sample_project',
        'findings': [
            {'file': 'sample_project/auth.py', 'line': 12, 'algorithm': 'RSA', 'risk': 'HIGH',
             'context': 'key = RSA.generate(2048)'},
            {'file': 'sample_project/utils.py', 'line': 7, 'algorithm': 'MD5', 'risk': 'HIGH',
             'context': 'h = hashlib.md5(data)'},
        ],
    }
    generate_html_report(sample, client_name="Sample Client", output_path="sample_report.html")