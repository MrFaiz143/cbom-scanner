"""
Reporter - Scan results ko different formats mein output karta hai.

v0.2.0 Changes:
- FIX: Network findings (jinme 'file'/'line' nahi hota) pe KeyError nahi aayega
- NEW: Summary me category-wise aur urgency-wise count
- NEW: Har finding ke saath recommendation + migration urgency
       (agar scanner ne di ho; purane scans me ye nahi hote, tab skip)
"""

import json
import textwrap


CATEGORY_LABELS = {
    'quantum_vulnerable': 'Quantum-vulnerable',
    'weak_classical': 'Weak / deprecated',
    'configuration': 'Configuration',
}

URGENCY_ORDER = ['HIGH', 'MEDIUM', 'FIX_NOW']


def _location(finding):
    """Folder scan me 'file', network scan me 'source' hota hai."""
    return finding.get('file') or finding.get('source') or 'network'


def _line_text(finding):
    """Line number ya '-' (network findings me line nahi hoti)."""
    line = finding.get('line')
    if isinstance(line, int) and line > 0:
        return f"{line:4d}"
    return "   -"


def _summary_counts(findings):
    """Category-wise aur urgency-wise count nikalo."""
    categories = {}
    urgencies = {}
    for f in findings:
        category = f.get('category')
        if category:
            categories[category] = categories.get(category, 0) + 1
        urgency = f.get('migration_urgency')
        if urgency:
            urgencies[urgency] = urgencies.get(urgency, 0) + 1
    return categories, urgencies


def print_console_report(scan_results):
    """Console par detailed report print karo."""
    findings = scan_results.get('findings', [])

    print("\n" + "=" * 70)
    print("CBOM SCAN REPORT")
    print("=" * 70)
    print(f"Scan Time:      {scan_results.get('scan_time', 'N/A')}")
    print(f"Folder:         {scan_results.get('folder', 'N/A')}")
    print(f"Files Scanned:  {scan_results.get('files_scanned', 0)}")
    print(f"Total Findings: {scan_results.get('total_findings', 0)}")

    categories, urgencies = _summary_counts(findings)
    if categories:
        parts = [f"{CATEGORY_LABELS.get(k, k)}: {v}" for k, v in categories.items()]
        print("By Category:    " + " | ".join(parts))
    if urgencies:
        parts = [f"{u}: {urgencies[u]}" for u in URGENCY_ORDER if u in urgencies]
        print("By Urgency:     " + " | ".join(parts))
    print("=" * 70)

    if not findings:
        print("\n  ✅ Koi vulnerable algorithm nahi mila.")
        return

    # Group by file / source
    by_file = {}
    for f in findings:
        by_file.setdefault(_location(f), []).append(f)

    print("\n  DETAILED FINDINGS:")
    print("  " + "-" * 66)

    for filepath, file_findings in by_file.items():
        print(f"\n  📄 {filepath}")
        for f in file_findings:
            risk = f.get('risk', 'UNKNOWN')
            risk_icon = {'HIGH': '🔴', 'MEDIUM': '🟡', 'LOW': '🟢'}.get(risk, '⚪')
            print(f"     {risk_icon} Line {_line_text(f)} | {f.get('algorithm', '?'):8s} | {f.get('reason', '')}")
            if f.get('context'):
                print(f"        → {f['context']}")
            if f.get('migration_urgency'):
                print(f"        Urgency: {f['migration_urgency']}")
            if f.get('recommendation'):
                wrapped = textwrap.fill(
                    f['recommendation'], width=64,
                    initial_indent="        Fix: ", subsequent_indent="             ")
                print(wrapped)


def save_json_report(scan_results, output_path):
    """Scan results ko JSON file mein save karo."""
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(scan_results, f, indent=2)
        print(f"\n[OK] JSON report saved: {output_path}")
        return True
    except Exception as e:
        print(f"[ERROR] Cannot save JSON: {e}")
        return False


def save_text_report(scan_results, output_path):
    """Scan results ko text file mein save karo."""
    try:
        findings = scan_results.get('findings', [])
        categories, urgencies = _summary_counts(findings)

        with open(output_path, 'w', encoding='utf-8') as f:
            f.write("=" * 70 + "\n")
            f.write("CBOM SCAN REPORT\n")
            f.write("=" * 70 + "\n")
            f.write(f"Scan Time: {scan_results.get('scan_time')}\n")
            f.write(f"Folder: {scan_results.get('folder')}\n")
            f.write(f"Files Scanned: {scan_results.get('files_scanned')}\n")
            f.write(f"Total Findings: {scan_results.get('total_findings')}\n")
            if categories:
                parts = [f"{CATEGORY_LABELS.get(k, k)}: {v}" for k, v in categories.items()]
                f.write("By Category: " + " | ".join(parts) + "\n")
            if urgencies:
                parts = [f"{u}: {urgencies[u]}" for u in URGENCY_ORDER if u in urgencies]
                f.write("By Urgency: " + " | ".join(parts) + "\n")
            f.write("=" * 70 + "\n\n")

            for finding in findings:
                f.write(f"[{finding.get('risk', 'UNKNOWN')}] {finding.get('algorithm', '?')}\n")
                f.write(f"  File: {_location(finding)}\n")
                f.write(f"  Line: {finding.get('line', 'N/A')}, Column: {finding.get('column', 'N/A')}\n")
                f.write(f"  Reason: {finding.get('reason', '')}\n")
                f.write(f"  Context: {finding.get('context', '')}\n")
                if finding.get('migration_urgency'):
                    f.write(f"  Urgency: {finding['migration_urgency']}\n")
                if finding.get('recommendation'):
                    f.write(f"  Recommendation: {finding['recommendation']}\n")
                f.write("\n")

        print(f"[OK] Text report saved: {output_path}")
        return True
    except Exception as e:
        print(f"[ERROR] Cannot save text report: {e}")
        return False