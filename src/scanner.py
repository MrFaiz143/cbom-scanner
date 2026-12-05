"""
CBOM Scanner - Main Scanning Module (v0.6.0)
Yeh module code files ko scan karta hai aur cryptographic
algorithms ko detect karta hai.

v0.6.0 Changes (Step 2 - client-ready findings):
- NEW: Har finding me 'recommendation' (NIST PQC replacement) aur
       'migration_urgency' (HIGH / MEDIUM / FIX_NOW)
- NEW: SSH keys detect (ssh-rsa, ssh-dss, ecdsa-sha2-nistp*) + id_rsa/id_dsa/
       id_ecdsa/authorized_keys files scan
- NEW: JWT algorithms (RS256/PS256 -> RSA, ES256 -> ECDSA)
- NEW: Node.js generateKeyPair('rsa'/'ec'), createECDH
- NEW: Python cryptography: ec.generate_private_key, ec.ECDH(), dh.generate_parameters
- NEW: DSA PEM header + PyCryptodome DSA import
- Naye algorithm names (EdDSA/X25519, AES-128, 3DES, RC4) Step 3 me, reporter dekhne ke baad

v0.5.0 Changes (Step 1 - bug fixes, B2B audit ke liye):
- FIX: PEM headers (-----BEGIN RSA PRIVATE KEY----- etc.) ab detect hote hain
       (pehle 'code syntax' check ki wajah se miss ho jate the)
- FIX: ECDSA.generate ab DSA bhi count nahi hota (double-count bug)
- FIX: WebCrypto "ECDH" ab DH bhi count nahi hota (double-count bug)
- FIX: License/prose noise filter ab sirf non-code lines pe lagta hai
       (pehle real code line bhi skip ho sakti thi)
- NEW: scan_folder(folder, skip_noise_folders=True) - client audit me
       backup/archive/old folders bhi scan karne ka option (purani keys wahan milti hain)
- NEW: 5 MB se badi files skip (memory/speed safety)
- NEW: Regex pehle se compile (tez scan)

v0.4.0 Changes:
- Har finding me 'category' field:
    quantum_vulnerable -> RSA, ECDSA, ECDH, DH, DSA (Shor's algorithm se tootte hain)
    weak_classical     -> MD5, SHA-1 (classically broken, quantum ki wajah se nahi)
- MD5/SHA-1 ka reason clear kiya (quantum-related nahi)
- Category-wise summary helper

v0.3.0 Changes:
- VS Code history folder skip (self-detection se bachne ke liye)
- TypeScript type definitions filter (RsaHashedKeyGenParams etc.)
- Documentation patterns ko aur strict kiya
"""

import os
import re
from datetime import datetime


# ============================================================
# CATEGORIES
# ============================================================
CATEGORY_QUANTUM = 'quantum_vulnerable'
CATEGORY_WEAK = 'weak_classical'

CATEGORY_LABELS = {
    CATEGORY_QUANTUM: 'Quantum-vulnerable',
    CATEGORY_WEAK: 'Weak / deprecated',
}


# Algorithms with SPECIFIC patterns
VULNERABLE_ALGORITHMS = {
    'RSA': {
        'risk': 'HIGH',
        'category': CATEGORY_QUANTUM,
        'reason': "Shor's algorithm breaks RSA (quantum-vulnerable)",
        'patterns': [
            r'RSA\.generate',
            r'RSA_generate_key',
            r'RSA_public_encrypt',
            r'RSA_private_decrypt',
            r'RSA_public_key',
            r'KeyPairGenerator\.getInstance\s*\(\s*["\']RSA',
            r'crypto\.subtle.*RSA',
            r'-----BEGIN\s+RSA',
            r'new\s+RSA',
            r'RSA\s*\.\s*generate',
            r'from\s+Crypto\.PublicKey\s+import\s+RSA',
            r'^\s*ssh-rsa\s+AAAA',
            r'["\'](RS|PS)(256|384|512)["\']',
            r'generateKeyPair(Sync)?\s*\(\s*["\']rsa',
        ]
    },
    'ECDSA': {
        'risk': 'HIGH',
        'category': CATEGORY_QUANTUM,
        'reason': "Shor's algorithm breaks ECDSA (quantum-vulnerable)",
        'patterns': [
            r'ECDSA\.generate',
            r'ecdsa\.SigningKey',
            r'KeyPairGenerator\.getInstance\s*\(\s*["\']EC',
            r'crypto\.subtle.*ECDSA',
            r'Signature\.getInstance\s*\(\s*["\']SHA\d+withECDSA',
            r'-----BEGIN\s+EC\s+PRIVATE',
            r'^\s*ecdsa-sha2-nistp\d+\s+AAAA',
            r'["\']ES(256|384|512)K?["\']',
            r'(?<![A-Za-z])ec\.generate_private_key',
            r'generateKeyPair(Sync)?\s*\(\s*["\']ec["\']',
        ]
    },
    'ECDH': {
        'risk': 'HIGH',
        'category': CATEGORY_QUANTUM,
        'reason': "Shor's algorithm breaks ECDH (quantum-vulnerable)",
        'patterns': [
            r'ECDH\.generate',
            r'KeyAgreement\.getInstance\s*\(\s*["\']ECDH',
            r'crypto\.subtle.*ECDH',
            r'generateECDHKeyPair',
            r'createECDH\s*\(',
            r'(?<![A-Za-z])ec\.ECDH\s*\(',
        ]
    },
    'DSA': {
        'risk': 'HIGH',
        'category': CATEGORY_QUANTUM,
        'reason': "Shor's algorithm breaks DSA (quantum-vulnerable)",
        'patterns': [
            # (?<![A-Za-z]) = pehle koi letter nahi (ECDSA.generate ko DSA na samjhe)
            r'(?<![A-Za-z])DSA\.generate',
            r'KeyPairGenerator\.getInstance\s*\(\s*["\']DSA',
            r'Signature\.getInstance\s*\(\s*["\']SHA\d+withDSA',
            r'(?<![A-Za-z])DSA_generate_parameters',
            r'^\s*ssh-dss\s+AAAA',
            r'-----BEGIN\s+DSA\s+PRIVATE',
            r'from\s+Crypto\.PublicKey\s+import\s+DSA',
        ]
    },
    'DH': {
        'risk': 'HIGH',
        'category': CATEGORY_QUANTUM,
        'reason': "Shor's algorithm breaks Diffie-Hellman (quantum-vulnerable)",
        'patterns': [
            r'Diffie[- ]?Hellman',
            r'DH_generate_parameters',
            r'DH_generate_key',
            r'DH_compute_key',
            r'KeyAgreement\.getInstance\s*\(\s*["\']DH',
            r'generateDHKeyPair',
            # (?<![A-Za-z]) = "ECDH" ko DH na samjhe
            r'crypto\.subtle.*(?<![A-Za-z])DH',
            r'(?<![A-Za-z])dh\.generate_parameters',
        ]
    },
    'SHA-1': {
        'risk': 'MEDIUM',
        'category': CATEGORY_WEAK,
        'reason': "SHA-1 has practical collision attacks and is deprecated (classically weak, not a quantum issue)",
        'patterns': [
            r'hashlib\.sha1',
            r'MessageDigest\.getInstance\s*\(\s*["\']SHA-?1',
            r'crypto\.createHash\s*\(\s*["\']sha1',
            r'SHA1_Init',
            r'hashlib\.sha1\(',
        ]
    },
    'MD5': {
        'risk': 'HIGH',
        'category': CATEGORY_WEAK,
        'reason': "MD5 is a broken hash function with classical collisions (weak, not a quantum issue)",
        'patterns': [
            r'hashlib\.md5',
            r'MessageDigest\.getInstance\s*\(\s*["\']MD5',
            r'crypto\.createHash\s*\(\s*["\']md5',
            r'MD5_Init',
            r'md5\.new\(',
            r'from\s+hashlib\s+import\s+md5',
        ]
    },
}

# Patterns ek baar compile karo (scan tez hota hai)
COMPILED_PATTERNS = {
    algo: [(p, re.compile(p, re.IGNORECASE)) for p in info['patterns']]
    for algo, info in VULNERABLE_ALGORITHMS.items()
}

# Client report ke liye: kya karna hai + kitni jaldi
RECOMMENDATIONS = {
    'RSA': {
        'recommendation': "Migrate to ML-KEM (FIPS 203) for key establishment and ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures; use hybrid (classical + PQC) during transition.",
        'urgency': 'HIGH',
    },
    'ECDSA': {
        'recommendation': "Migrate signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); start with long-lived signing keys and use hybrid signatures during transition.",
        'urgency': 'MEDIUM',
    },
    'ECDH': {
        'recommendation': "Replace with ML-KEM (FIPS 203), using hybrid key exchange (classical + ML-KEM) in the transition. Key exchange is exposed to harvest-now-decrypt-later.",
        'urgency': 'HIGH',
    },
    'DSA': {
        'recommendation': "DSA is legacy (not approved for new signature generation under FIPS 186-5). Replace with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
        'urgency': 'MEDIUM',
    },
    'DH': {
        'recommendation': "Replace with ML-KEM (FIPS 203), using hybrid key exchange in the transition. Key exchange is exposed to harvest-now-decrypt-later.",
        'urgency': 'HIGH',
    },
    'SHA-1': {
        'recommendation': "Replace with SHA-256/SHA-384 or SHA-3. Classical weakness, not a quantum issue - fix as normal security hygiene.",
        'urgency': 'FIX_NOW',
    },
    'MD5': {
        'recommendation': "Replace with SHA-256/SHA-384 or SHA-3 (for passwords use Argon2, bcrypt or scrypt). Classical weakness, not a quantum issue - fix now.",
        'urgency': 'FIX_NOW',
    },
}

# File extensions jo scan karne hain
SCANNABLE_EXTENSIONS = (
    '.py', '.java', '.js', '.ts', '.jsx', '.tsx', '.c', '.cpp', '.h', '.hpp',
    '.go', '.rs', '.php', '.rb', '.cs', '.swift', '.kt', '.scala',
    '.conf', '.config', '.cfg', '.ini',
    '.yml', '.yaml', '.json', '.env', '.properties',
    '.pem', '.crt', '.key', '.pub',
    'id_rsa', 'id_dsa', 'id_ecdsa', 'authorized_keys'
)

# Is size se badi file skip hogi (5 MB)
MAX_FILE_SIZE = 5 * 1024 * 1024

# Files jo skip karni hain (naam ke hisaab se)
SKIP_FILES = {
    'license', 'license.txt', 'licence', 'copying', 'copyright',
    'readme', 'readme.txt', 'readme.md', 'changelog', 'changes',
    'news', 'news.txt', 'authors', 'contributors', 'thanks',
    'setup.xml', 'branding.xml',  # Office installer metadata
}

# Folders jo HAMESHA skip honge
CORE_SKIP_FOLDERS = {
    # Development
    'node_modules', 'venv', 'env', '.git', '__pycache__',
    'dist', 'build', 'target', '.vscode', '.idea', 'vendor',
    'bower_components', 'jspm_packages',

    # VS Code history aur AppData (self-detection se bachne ke liye)
    'History',
    'Roaming',

    # Office installers
    'office 2007', 'Office 2007', 'OFFICE 2007',
    'Office 2013', 'office 2013', 'OFFICE 2013',
    'Office Professional Plus 2010', 'office professional plus 2010',
    'Office 2010', 'Office 2016', 'Office 2019', 'Office 365',

    # Apne scanner ke output
    'reports',
}

# Folders jo optional skip hote hain (client audit me inhe scan karna chahiye,
# kyunki purani keys aur configs aksar backup/old folders me padi milti hain)
OPTIONAL_SKIP_FOLDERS = {
    'backup', 'Backup', 'BACKUP',
    'archive', 'Archive', 'ARCHIVE',
    'old', 'Old', 'OLD',
}

# Purane code ke liye compatible naam (dono ka union)
SKIP_FOLDERS = CORE_SKIP_FOLDERS | OPTIONAL_SKIP_FOLDERS

# File name patterns jo skip karne hain
SKIP_FILE_PATTERNS = [
    r'.*\.min\.js$',       # Minified JS
    r'.*\.min\.css$',      # Minified CSS
    r'.*-min\.js$',        # Minified JS (alternative)
    r'.*\.bundle\.js$',    # Bundled JS
    r'.*\.chunk\.js$',     # Chunked JS
    r'.*\.map$',           # Source maps
]

# Paths jo skip karne hain (self-exclusion)
SKIP_PATH_KEYWORDS = [
    'Cbom-Scanner',
    'cbom-scanner',
    'CBOM-Scanner',
]


# ============================================================
# NOISE FILTERS
# ============================================================

# Comments - hamesha skip
COMMENT_NOISE = [
    r'^\s*#',              # Python comment
    r'^\s*//',             # C/JS comment
    r'^\s*\*',             # Block comment
    r'^\s*<!--',           # HTML comment
    r'^\s*"""',            # Python docstring
    r'^\s*\'\'\'',         # Python docstring
]

# Technical noise - hamesha skip
ALWAYS_NOISE = [
    # Time format strings
    r'%dH%dM',
    r'%dH',

    # TypeScript type definitions
    r'RsaHashedKeyGenParams',
    r'EcKeyGenParams',
    r'ReadonlyArray<KeyUsage>',
    r'algorithm:\s*\w+Params',
    r'generateKey\(algorithm:',

    # Type annotations (colon followed by type name)
    r':\s*Rsa\w+',
    r':\s*Ec\w+',
]

# License/prose text - sirf tab skip jab line me code syntax NA ho
PROSE_NOISE = [
    r'[A-Z][a-z]+\s+[A-Z][a-z]+\s+[A-Z][a-z]+',
    r'Inc\.',
    r'Corporation',
    r'Foundation',
    r'Copyright',
]

# Strong code signs: assignment, function call, import, require
STRONG_CODE = re.compile(r'[=(]|\bimport\b|\brequire\b')

# PEM key headers (code syntax nahi hota, par real finding hain)
PEM_HEADER = re.compile(r'-----BEGIN\s+[A-Z ]+-----')

# SSH public key lines (ssh-rsa AAAA... user@host)
SSH_KEY_LINE = re.compile(r'^\s*(ssh-rsa|ssh-dss|ecdsa-sha2-nistp\d+)\s+AAAA')


def get_algorithm_category(algorithm):
    """Algorithm ka category return karo (quantum_vulnerable / weak_classical / None)."""
    info = VULNERABLE_ALGORITHMS.get(algorithm)
    if info:
        return info.get('category')
    return None


def should_skip_path(filepath):
    """Check karo ki filepath ko skip karna chahiye ya nahi."""
    for keyword in SKIP_PATH_KEYWORDS:
        if keyword in filepath:
            return True
    return False


def should_skip_file(filename):
    """Check karo ki filename ko skip karna chahiye ya nahi."""
    filename_lower = filename.lower()

    # Exact name check
    if filename_lower in SKIP_FILES:
        return True

    # Pattern check
    for pattern in SKIP_FILE_PATTERNS:
        if re.match(pattern, filename, re.IGNORECASE):
            return True

    return False


def is_real_crypto_usage(line, match_start, algorithm):
    """
    Check karo ki yeh line actually cryptographic usage hai ya nahi.

    Returns:
        bool: True agar real crypto usage hai
    """
    # 1) Comments - skip
    for pattern in COMMENT_NOISE:
        if re.search(pattern, line):
            return False

    # 2) Technical noise - skip
    for pattern in ALWAYS_NOISE:
        if re.search(pattern, line):
            return False

    # 3) PEM key header ya SSH key line - real finding
    if PEM_HEADER.search(line) or SSH_KEY_LINE.search(line):
        return True

    # Line bahut lambi hai? Minified code ho sakta hai
    if len(line) > 500:
        return False

    # 4) License/prose text - sirf tab skip jab line me strong code syntax na ho
    if not STRONG_CODE.search(line):
        for pattern in PROSE_NOISE:
            if re.search(pattern, line):
                return False

    # 5) Check karo ki line mein actual code syntax hai
    code_indicators = [
        r'=',                  # Assignment
        r'\(',                 # Function call
        r'import',             # Import statement
        r'from',               # Import statement
        r'require',            # Require statement
        r'new\s+',             # Object creation
        r'\.',                 # Method call
    ]

    has_code_syntax = any(re.search(p, line) for p in code_indicators)

    if not has_code_syntax:
        return False

    return True


def scan_file(filepath):
    """Ek file ko scan karo aur vulnerable algorithms detect karo."""
    findings = []

    # File ka naam check karo
    filename = os.path.basename(filepath)
    if should_skip_file(filename):
        return findings

    try:
        # Bahut badi file skip karo
        if os.path.getsize(filepath) > MAX_FILE_SIZE:
            return findings

        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()

        for algo, info in VULNERABLE_ALGORITHMS.items():
            for line_num, line in enumerate(lines, 1):
                for pattern_str, compiled in COMPILED_PATTERNS[algo]:
                    match = compiled.search(line)
                    if match:
                        # Check karo ki real usage hai ya nahi
                        if not is_real_crypto_usage(line, match.start(), algo):
                            continue

                        findings.append({
                            'file': filepath,
                            'line': line_num,
                            'column': match.start() + 1,
                            'algorithm': algo,
                            'category': info['category'],
                            'risk': info['risk'],
                            'reason': info['reason'],
                            'context': line.strip()[:120],
                            'matched_pattern': pattern_str,
                            'recommendation': RECOMMENDATIONS.get(algo, {}).get('recommendation', ''),
                            'migration_urgency': RECOMMENDATIONS.get(algo, {}).get('urgency', ''),
                        })
                        break  # Ek line mein ek hi finding per algorithm
    except Exception as e:
        print(f"[ERROR] Cannot read {filepath}: {e}")

    return findings


def scan_folder(folder_path, skip_noise_folders=True):
    """
    Poore folder ko recursively scan karo.

    skip_noise_folders=True  -> backup/archive/old folders skip (default, purane jaisa)
    skip_noise_folders=False -> inhe bhi scan karo (client audit ke liye recommended)
    """
    all_findings = []
    files_scanned = 0
    files_skipped = 0
    files_self_excluded = 0

    active_skip_folders = SKIP_FOLDERS if skip_noise_folders else CORE_SKIP_FOLDERS

    print(f"[INFO] Scanning folder: {folder_path}")
    print(f"[INFO] Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    if not skip_noise_folders:
        print("[INFO] Backup/archive/old folders bhi scan ho rahe hain")

    for root, dirs, files in os.walk(folder_path):
        # Skip unnecessary folders
        dirs[:] = [d for d in dirs if d not in active_skip_folders]

        for file in files:
            filepath = os.path.join(root, file)

            # Self-exclusion check
            if should_skip_path(filepath):
                files_self_excluded += 1
                continue

            if file.endswith(SCANNABLE_EXTENSIONS):
                findings = scan_file(filepath)
                all_findings.extend(findings)
                files_scanned += 1
            else:
                files_skipped += 1

    summary = {
        'scan_time': datetime.now().isoformat(),
        'folder': folder_path,
        'files_scanned': files_scanned,
        'files_skipped': files_skipped,
        'files_self_excluded': files_self_excluded,
        'total_findings': len(all_findings),
        'quantum_vulnerable_count': sum(1 for f in all_findings if f.get('category') == CATEGORY_QUANTUM),
        'weak_classical_count': sum(1 for f in all_findings if f.get('category') == CATEGORY_WEAK),
        'findings': all_findings
    }

    print(f"[INFO] Files scanned: {files_scanned}")
    print(f"[INFO] Files skipped: {files_skipped}")
    print(f"[INFO] Files self-excluded: {files_self_excluded}")
    print(f"[INFO] Total findings: {len(all_findings)}")
    print(f"[INFO] Quantum-vulnerable: {summary['quantum_vulnerable_count']} | "
          f"Weak/deprecated: {summary['weak_classical_count']}")

    return summary


def get_algorithm_summary(findings):
    """Algorithm-wise count return karo."""
    algo_count = {}
    for f in findings:
        algo = f['algorithm']
        if algo not in algo_count:
            algo_count[algo] = {
                'count': 0,
                'risk': f['risk'],
                'category': f.get('category') or get_algorithm_category(algo),
            }
        algo_count[algo]['count'] += 1
    return algo_count


def get_category_summary(findings):
    """Category-wise count return karo."""
    counts = {CATEGORY_QUANTUM: 0, CATEGORY_WEAK: 0}
    for f in findings:
        category = f.get('category') or get_algorithm_category(f.get('algorithm'))
        if category in counts:
            counts[category] += 1
    return counts


if __name__ == "__main__":
    target = input("Enter folder path to scan: ").strip().strip('"')

    if not os.path.exists(target):
        print(f"[ERROR] Path does not exist: {target}")
    else:
        include_backups = input("Backup/archive/old folders bhi scan karein? (y/N): ").strip().lower() == 'y'
        results = scan_folder(target, skip_noise_folders=not include_backups)

        print("\n" + "=" * 70)
        print("SCAN SUMMARY")
        print("=" * 70)

        algo_summary = get_algorithm_summary(results['findings'])
        for algo, data in sorted(algo_summary.items(), key=lambda x: -x[1]['count']):
            label = CATEGORY_LABELS.get(data['category'], 'Other')
            print(f"  {algo:8s} | {label:18s} | Risk: {data['risk']:6s} | Occurrences: {data['count']}")