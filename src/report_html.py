"""
Report HTML - Client-facing Quantum-Readiness Assessment Report (v1.0.0)

Single-file HTML, koi external resource nahi (fonts/JS/CSS sab inline).
A4 print-ready: browser me Ctrl+P -> "Save as PDF".

Input: scanner.scan_folder() ya network scan ka result dict (jisme 'findings' list ho).
Branding: "Master's Mind Technologies" (BRAND_NAME badalne ke liye neeche constant dekho).
"""

import html
import os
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

MAX_ROWS_PER_ALGO = 25   # detailed findings me ek algorithm ke max rows
TOP_LOCATIONS = 10       # "most affected" table me kitne rows

URGENCY_ORDER = ['HIGH', 'MEDIUM', 'FIX_NOW']
URGENCY_META = {
    'HIGH': ('High', '#b42318'),
    'MEDIUM': ('Medium', '#b54708'),
    'FIX_NOW': ('Fix now', '#5925dc'),
}
CATEGORY_LABELS = {
    'quantum_vulnerable': 'Quantum-vulnerable',
    'weak_classical': 'Weak / deprecated',
    'configuration': 'Configuration',
}

_esc = html.escape


_CSS = """
:root { --ink:#101828; --muted:#475467; --line:#d0d5dd; --soft:#f2f4f7; --brand:#0b3a6f; }
* { box-sizing: border-box; }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body { margin:0; color:var(--ink); background:#fff; line-height:1.5;
       font-family: "Segoe UI", Roboto, Helvetica, Arial, sans-serif; font-size:14px; }
.page { max-width: 860px; margin: 0 auto; padding: 28px 24px 40px; }
h1 { font-size: 34px; line-height:1.15; margin: 0 0 8px; color: var(--brand); }
h2 { font-size: 20px; margin: 34px 0 10px; padding-bottom: 6px; border-bottom: 2px solid var(--brand);
     color: var(--brand); break-after: avoid; }
h3 { font-size: 15px; margin: 20px 0 6px; break-after: avoid; }
p { margin: 6px 0; }
.muted { color: var(--muted); }
.small { font-size: 12px; }
.cover { min-height: 90vh; display:flex; flex-direction:column; justify-content:space-between;
         border-left: 8px solid var(--brand); padding-left: 28px; }
.cover .brand { font-size: 18px; font-weight: 700; letter-spacing: .3px; }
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
table { width:100%; border-collapse: collapse; margin: 8px 0 14px; font-size: 13px; }
th, td { text-align:left; vertical-align: top; padding: 7px 8px; border-bottom: 1px solid var(--line); }
th { background: var(--soft); font-size: 12px; text-transform: uppercase; letter-spacing: .4px; color: var(--muted); }
tr { break-inside: avoid; }
code, .mono { font-family: Consolas, "Courier New", monospace; font-size: 12px; word-break: break-all; }
.badge { display:inline-block; border:1.5px solid; border-radius: 999px; padding: 1px 9px; font-size: 12px; font-weight: 600; white-space: nowrap; }
.phase { border:1px solid var(--line); border-left: 5px solid var(--brand); border-radius: 6px; padding: 10px 14px; margin: 10px 0; break-inside: avoid; }
.phase h3 { margin: 0 0 4px; }
ul { margin: 6px 0 6px 20px; padding: 0; }
.footer { margin-top: 36px; padding-top: 10px; border-top: 1px solid var(--line); font-size: 12px; color: var(--muted); }
.btn { position: fixed; top: 12px; right: 12px; background: var(--brand); color:#fff; border:0; border-radius: 6px;
       padding: 8px 14px; font-size: 13px; cursor: pointer; }
@media (max-width: 640px) { .cards { grid-template-columns: repeat(2, 1fr); } .cover dl { grid-template-columns: 1fr; } }
@media print {
  .btn { display: none; }
  .page { max-width: none; padding: 0; }
  .cover { page-break-after: always; min-height: 250mm; }
  h2 { page-break-after: avoid; }
}
@page { size: A4; margin: 16mm 14mm; }
"""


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


def _build_rows(scan_results):
    """Har finding ko report-friendly row me badlo."""
    folder = scan_results.get('folder') or ''
    rows = []
    for f in scan_results.get('findings', []):
        algo = str(f.get('algorithm', 'Unknown'))
        location = f.get('file') or f.get('source') or 'network'
        line = f.get('line')
        rows.append({
            'algo': algo,
            'category': get_category(f),
            'urgency': _urgency_for(f, algo),
            'location': _short_path(location, folder),
            'line': line if isinstance(line, int) and line > 0 else None,
            'context': str(f.get('context', ''))[:140],
        })
    return rows


def _urgency_sort_key(urgency):
    return URGENCY_ORDER.index(urgency) if urgency in URGENCY_ORDER else len(URGENCY_ORDER)


def generate_html_report(scan_results, client_name="Client", scope_label=None,
                         output_path=None, report_date=None):
    """
    Client-ready HTML report banao.

    Args:
        scan_results (dict): scan ka result ('findings' list ke saath)
        client_name (str): client/company ka naam (cover page pe)
        scope_label (str): kya scan hua (default: scan folder / host)
        output_path (str): HTML file ka path (optional)
        report_date (str): report ki date (default: aaj)

    Returns:
        str: poora HTML
    """
    rows = _build_rows(scan_results)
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

    by_algo = defaultdict(list)
    for r in rows:
        by_algo[r['algo']].append(r)

    def algo_urgency(algo):
        return by_algo[algo][0]['urgency']

    algo_order = sorted(by_algo, key=lambda a: (_urgency_sort_key(algo_urgency(a)), -len(by_algo[a]), a))

    p = []  # html parts
    p.append("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">")
    p.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    p.append(f"<title>Quantum-Readiness Assessment - {_esc(client_name)}</title>")
    p.append(f"<style>{_CSS}</style></head><body>")
    p.append("<button class=\"btn\" onclick=\"window.print()\">Print / Save as PDF</button>")
    p.append("<div class=\"page\">")

    # ---------- COVER ----------
    p.append("<section class=\"cover\"><div>")
    p.append(f"<div class=\"brand\">{_esc(BRAND_NAME)}</div>")
    p.append("<div style=\"height:90px\"></div>")
    p.append("<h1>Quantum-Readiness<br>Assessment Report</h1>")
    p.append("<p class=\"muted\">Cryptographic inventory (CBOM) and post-quantum migration guidance</p>")
    p.append("<dl>")
    p.append(f"<dt>Prepared for</dt><dd>{_esc(client_name)}</dd>")
    p.append(f"<dt>Scope</dt><dd>{_esc(scope)}</dd>")
    p.append(f"<dt>Scan date</dt><dd>{_esc(scan_time)}</dd>")
    p.append(f"<dt>Report date</dt><dd>{_esc(today)}</dd>")
    p.append(f"<dt>Report ID</dt><dd>{_esc(report_id)}</dd>")
    p.append(f"<dt>Prepared by</dt><dd>{_esc(BRAND_NAME)}</dd>")
    p.append(f"<dt>Tool</dt><dd>{_esc(tool)}</dd>")
    p.append("</dl></div>")
    p.append("<div class=\"conf small\"><strong>Confidential.</strong> This report is intended only for "
             f"{_esc(client_name)}. It describes cryptographic usage found in the authorised scope and "
             "must not be shared with third parties without permission.</div>")
    p.append("</section>")

    # ---------- EXECUTIVE SUMMARY ----------
    p.append("<h2>1. Executive summary</h2>")
    if total == 0:
        p.append("<p>No quantum-vulnerable or weak cryptographic usage was detected in the scanned scope. "
                 "This does not prove that none exists: see the limitations section.</p>")
    else:
        q = category_counts.get('quantum_vulnerable', 0)
        w = category_counts.get('weak_classical', 0)
        p.append(f"<p>The assessment found <strong>{total}</strong> cryptographic findings across "
                 f"<strong>{len(locations)}</strong> location(s). <strong>{q}</strong> relate to public-key "
                 "cryptography that a future quantum computer could break, and "
                 f"<strong>{w}</strong> relate to algorithms that are already weak or deprecated today.</p>")

    p.append("<div class=\"cards\">")
    p.append(f"<div class=\"card\"><div class=\"n\">{total}</div><div class=\"l\">Total findings</div></div>")
    for u in URGENCY_ORDER:
        label, color = URGENCY_META[u]
        p.append(f"<div class=\"card\"><div class=\"n\" style=\"color:{color}\">{urgency_counts.get(u, 0)}</div>"
                 f"<div class=\"l\">{_esc(label)} urgency</div></div>")
    p.append("</div>")

    if total:
        p.append("<div class=\"bar\">")
        for u in URGENCY_ORDER:
            n = urgency_counts.get(u, 0)
            if n:
                color = URGENCY_META[u][1]
                p.append(f"<span style=\"width:{n * 100.0 / total:.2f}%;background:{color}\"></span>")
        other = total - sum(urgency_counts.get(u, 0) for u in URGENCY_ORDER)
        if other:
            p.append(f"<span style=\"width:{other * 100.0 / total:.2f}%;background:#98a2b3\"></span>")
        p.append("</div>")
        p.append("<div class=\"legend\">Share of findings by urgency (High / Medium / Fix now).</div>")

        p.append("<h3>Key messages</h3><ul>")
        if urgency_counts.get('HIGH'):
            p.append(f"<li><strong>{urgency_counts['HIGH']} High:</strong> key exchange and encryption "
                     "(including RSA) are exposed to &ldquo;harvest now, decrypt later&rdquo;. Start the "
                     "migration planning here.</li>")
        if urgency_counts.get('MEDIUM'):
            p.append(f"<li><strong>{urgency_counts['MEDIUM']} Medium:</strong> digital signatures and "
                     "certificates. Migrate long-lived signing keys first.</li>")
        if urgency_counts.get('FIX_NOW'):
            p.append(f"<li><strong>{urgency_counts['FIX_NOW']} Fix now:</strong> classically weak algorithms "
                     "(for example MD5, SHA-1, DES, 3DES, RC4). These are not a quantum issue and should be "
                     "replaced immediately.</li>")
        p.append("</ul>")

    # ---------- FINDINGS BY ALGORITHM ----------
    p.append("<h2>2. Findings by algorithm</h2>")
    if algo_order:
        p.append("<table><thead><tr><th>Algorithm</th><th>Category</th><th>Urgency</th>"
                 "<th>Findings</th><th>Locations</th><th>Recommended replacement</th></tr></thead><tbody>")
        for algo in algo_order:
            items = by_algo[algo]
            pqc = PQC_REPLACEMENTS.get(algo, {})
            repl = pqc.get('replacement', 'Manual review')
            std = pqc.get('standard', '')
            repl_html = _esc(repl) + (f"<br><span class=\"muted small\">{_esc(std)}</span>" if std else "")
            p.append("<tr>"
                     f"<td><strong>{_esc(algo)}</strong></td>"
                     f"<td>{_esc(CATEGORY_LABELS.get(items[0]['category'], items[0]['category']))}</td>"
                     f"<td>{_badge(items[0]['urgency'])}</td>"
                     f"<td>{len(items)}</td>"
                     f"<td>{len({i['location'] for i in items})}</td>"
                     f"<td>{repl_html}</td></tr>")
        p.append("</tbody></table>")
    else:
        p.append("<p class=\"muted\">No findings.</p>")

    # ---------- MOST AFFECTED LOCATIONS ----------
    if rows:
        p.append("<h2>3. Most affected locations</h2>")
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
        p.append("<h2>4. Detailed findings</h2>")
        p.append(f"<p class=\"muted small\">Up to {MAX_ROWS_PER_ALGO} entries per algorithm are listed here. "
                 "The full list with every occurrence is in the accompanying CBOM (CycloneDX 1.6 JSON).</p>")
        for algo in algo_order:
            items = by_algo[algo]
            p.append(f"<h3>{_esc(algo)} &nbsp;{_badge(items[0]['urgency'])}</h3>")
            p.append("<table><thead><tr><th>Location</th><th>Line</th><th>Evidence</th></tr></thead><tbody>")
            for r in items[:MAX_ROWS_PER_ALGO]:
                line = r['line'] if r['line'] else "-"
                p.append(f"<tr><td class=\"mono\">{_esc(r['location'])}</td><td>{line}</td>"
                         f"<td><code>{_esc(r['context'])}</code></td></tr>")
            if len(items) > MAX_ROWS_PER_ALGO:
                p.append(f"<tr><td colspan=\"3\" class=\"muted\">... and {len(items) - MAX_ROWS_PER_ALGO} "
                         "more (see CBOM).</td></tr>")
            p.append("</tbody></table>")

    # ---------- ROADMAP ----------
    p.append("<h2>5. Suggested migration roadmap</h2>")
    p.append("<p class=\"muted small\">Suggested order of work. Exact dates depend on your systems, vendors and "
             "risk appetite.</p>")
    step = 1
    if urgency_counts.get('FIX_NOW'):
        p.append(f"<div class=\"phase\"><h3>Phase {step}: Fix weak algorithms now</h3>"
                 "<ul><li>Replace MD5, SHA-1, DES, 3DES and RC4 with SHA-3 (or SHA-256 and above) and AES-256-GCM "
                 "or ChaCha20-Poly1305.</li>"
                 "<li>For password storage use Argon2, bcrypt or scrypt instead of plain hashes.</li></ul></div>")
        step += 1
    if urgency_counts.get('HIGH'):
        p.append(f"<div class=\"phase\"><h3>Phase {step}: Protect key exchange and encryption</h3>"
                 "<ul><li>Prioritise data that must stay confidential for many years.</li>"
                 "<li>Adopt hybrid key exchange (classical + ML-KEM, FIPS 203) in TLS, VPN and SSH where "
                 "supported.</li>"
                 "<li>Replace RSA key transport and Diffie-Hellman in application code with ML-KEM based "
                 "designs.</li></ul></div>")
        step += 1
    if urgency_counts.get('MEDIUM'):
        p.append(f"<div class=\"phase\"><h3>Phase {step}: Plan signature and certificate migration</h3>"
                 "<ul><li>Inventory long-lived signing keys, code-signing keys and certificates.</li>"
                 "<li>Plan migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); confirm CA, HSM and vendor "
                 "support first.</li></ul></div>")
        step += 1
    p.append(f"<div class=\"phase\"><h3>Phase {step}: Build crypto-agility and governance</h3>"
             "<ul><li>Keep a living cryptographic inventory (CBOM) and re-scan regularly.</li>"
             "<li>Wrap cryptography behind a small internal interface so algorithms can be swapped without "
             "rewriting applications.</li>"
             "<li>Ask software vendors for their CBOM and PQC roadmap.</li></ul></div>")

    # ---------- METHOD & LIMITATIONS ----------
    p.append("<h2>6. Method and limitations</h2><ul>")
    p.append("<li>Findings come from automated pattern-based analysis of the files provided and/or an "
             "observed TLS handshake with hosts you authorised. Results can include false positives and "
             "false negatives.</li>")
    p.append("<li>Cryptography inside compiled binaries, obfuscated code, third-party services or runtime-only "
             "configuration is not visible to this scan.</li>")
    p.append("<li>Algorithm names such as RSA or ECDSA are flagged because they are quantum-vulnerable "
             "<em>in principle</em>; actual risk depends on key lifetime, data sensitivity and how the key is "
             "used.</li>")
    p.append("<li>This is an assessment, not a certification that a system is quantum-safe. Replacement "
             "guidance follows NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA).</li>")
    p.append("</ul>")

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