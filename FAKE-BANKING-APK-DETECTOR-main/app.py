import os
import time
import sqlite3
import requests
import hashlib
import json
import tempfile
from flask import Flask, request, jsonify, render_template

app = Flask(__name__)

# ==============================
# 🔑 API Configuration
# ==============================
VT_API_KEY = os.getenv("VT_API_KEY", "eb72f2529e1b34888f1f5c7908471f243fd2bcd2378130dd8bfc41ed3a044a73")
VT_HEADERS = {"x-apikey": VT_API_KEY}

MOBSF_API_KEY = "23daa8961cb6279a91b066301e48dee66b13dfb5c798d21cf9ae4bf2e1ded2af"
MOBSF_BASE_URL = "http://localhost:8000"
MOBSF_HEADERS = {"Authorization": MOBSF_API_KEY}

# Banking-related keywords for fake app detection
BANKING_KEYWORDS = [
    'bank', 'banking', 'finance', 'financial', 'money', 'payment', 'wallet', 
    'transfer', 'account', 'credit', 'debit', 'loan', 'mortgage', 'investment',
    'paypal', 'visa', 'mastercard', 'american express', 'discover'
]

SUSPICIOUS_PERMISSIONS = [
    'android.permission.SEND_SMS',
    'android.permission.READ_SMS',
    'android.permission.RECEIVE_SMS',
    'android.permission.READ_PHONE_STATE',
    'android.permission.CALL_PHONE',
    'android.permission.ACCESS_FINE_LOCATION',
    'android.permission.CAMERA',
    'android.permission.RECORD_AUDIO',
    'android.permission.READ_CONTACTS',
    'android.permission.WRITE_EXTERNAL_STORAGE',
    'android.permission.SYSTEM_ALERT_WINDOW'
]

# ==============================
# 📂 Enhanced Database Setup
# ==============================
def init_db():
    """Initialize SQLite tables for VirusTotal and MobSF data storage."""
    conn = sqlite3.connect("virustotal.db", timeout=30)
    cursor = conn.cursor()
    
    # Files table - main file metadata
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS files (
            sha256 TEXT PRIMARY KEY,
            filename TEXT,
            size INTEGER,
            type_description TEXT,
            md5 TEXT,
            sha1 TEXT,
            magic TEXT,
            meaningful_name TEXT,
            reputation INTEGER,
            first_submission_date INTEGER,
            last_modification_date INTEGER,
            times_submitted INTEGER,
            total_votes_harmless INTEGER,
            total_votes_malicious INTEGER,
            upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Analysis stats - aggregated detection counts
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS analysis_stats (
            sha256 TEXT PRIMARY KEY,
            harmless INTEGER DEFAULT 0,
            malicious INTEGER DEFAULT 0,
            suspicious INTEGER DEFAULT 0,
            undetected INTEGER DEFAULT 0,
            timeout INTEGER DEFAULT 0,
            verdict TEXT,
            FOREIGN KEY(sha256) REFERENCES files(sha256)
        )
    """)
    
    # Engine detections - per-engine results
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sha256 TEXT,
            engine_name TEXT,
            category TEXT,
            result TEXT,
            method TEXT,
            engine_version TEXT,
            engine_update TEXT,
            FOREIGN KEY(sha256) REFERENCES files(sha256)
        )
    """)
    
    # MobSF Analysis Results
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS mobsf_analysis (
            sha256 TEXT PRIMARY KEY,
            package_name TEXT,
            app_name TEXT,
            developer_display_name TEXT,
            version_name TEXT,
            version_code TEXT,
            min_sdk TEXT,
            target_sdk TEXT,
            max_sdk TEXT,
            platform TEXT,
            file_type TEXT,
            signing_status TEXT,
            certificate_info TEXT,
            is_banking_related INTEGER DEFAULT 0,
            risk_score INTEGER DEFAULT 0,
            FOREIGN KEY(sha256) REFERENCES files(sha256)
        )
    """)
    
    # MobSF Digital Signatures
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS mobsf_certificates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sha256 TEXT,
            certificate_md5 TEXT,
            certificate_sha1 TEXT,
            certificate_sha256 TEXT,
            issuer_dn TEXT,
            subject_dn TEXT,
            serial_number TEXT,
            signature_algorithm TEXT,
            public_key_algorithm TEXT,
            public_key_size INTEGER,
            valid_from TEXT,
            valid_until TEXT,
            fingerprint_md5 TEXT,
            fingerprint_sha1 TEXT,
            fingerprint_sha256 TEXT,
            is_self_signed BOOLEAN,
            common_name TEXT,
            organization TEXT,
            organizational_unit TEXT,
            country TEXT,
            state TEXT,
            locality TEXT,
            FOREIGN KEY(sha256) REFERENCES files(sha256)
        )
    """)
    
    # MobSF Permissions
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS mobsf_permissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sha256 TEXT,
            permission_name TEXT,
            permission_type TEXT,
            description TEXT,
            protection_level TEXT,
            is_suspicious INTEGER DEFAULT 0,
            FOREIGN KEY(sha256) REFERENCES files(sha256)
        )
    """)
    
    # MobSF Security Issues
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS mobsf_security_issues (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sha256 TEXT,
            issue_type TEXT,
            severity TEXT,
            title TEXT,
            description TEXT,
            file_path TEXT,
            line_number INTEGER,
            FOREIGN KEY(sha256) REFERENCES files(sha256)
        )
    """)
    
    # MobSF Complete Report Data
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS mobsf_reports (
            sha256 TEXT PRIMARY KEY,
            security_score INTEGER,
            security_grade TEXT,
            findings_summary TEXT,
            code_analysis TEXT,
            binary_analysis TEXT,
            file_analysis TEXT,
            network_analysis TEXT,
            FOREIGN KEY(sha256) REFERENCES files(sha256)
        )
    """)

    conn.commit()
    conn.close()

# Initialize database
init_db()

# ==============================
# 🔧 Helper Functions
# ==============================
def get_sha256(file):
    """Calculate SHA256 hash of uploaded file."""
    sha256 = hashlib.sha256()
    for chunk in iter(lambda: file.read(4096), b""):
        sha256.update(chunk)
    file.seek(0)
    return sha256.hexdigest()

def is_banking_related(app_name, package_name):
    """Check if app appears to be banking-related."""
    text_to_check = f"{app_name} {package_name}".lower()
    return any(keyword in text_to_check for keyword in BANKING_KEYWORDS)

def calculate_risk_score(permissions, security_issues, is_banking):
    """Calculate risk score based on permissions and security issues."""
    score = 0
    
    # Base score for banking apps
    if is_banking:
        score += 30
    
    # Add points for suspicious permissions
    suspicious_perms = [p for p in permissions if p in SUSPICIOUS_PERMISSIONS]
    score += len(suspicious_perms) * 10
    
    # Add points for security issues
    score += len(security_issues) * 15
    
    return min(score, 100)

def poll_analysis(analysis_id, timeout=60, interval=3):
    """Poll VirusTotal analysis until completion."""
    print(f"DEBUG: Polling VT analysis {analysis_id}")
    start = time.time()
    url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    
    while time.time() - start < timeout:
        try:
            r = requests.get(url, headers=VT_HEADERS)
            if r.status_code == 200:
                j = r.json()
                status = j.get("data", {}).get("attributes", {}).get("status")
                print(f"DEBUG: VT Analysis status: {status}")
                if status == "completed":
                    return j
            time.sleep(interval)
        except Exception as e:
            print(f"ERROR: VT Polling failed: {e}")
            break
    
    print(f"WARNING: VT Analysis polling timed out after {timeout}s")
    return None

# ==============================
# 🛡️ MobSF Integration Functions
# ==============================
def check_mobsf_status():
    """Check if MobSF server is running and API key is valid."""
    try:
        response = requests.get(f"{MOBSF_BASE_URL}/", timeout=10)
        if response.status_code == 200:
            print("✅ MobSF server is running")
            return True
        else:
            print(f"❌ MobSF server returned {response.status_code}")
            return False
    except requests.exceptions.RequestException as e:
        print(f"❌ Cannot connect to MobSF server: {e}")
        return False

def upload_to_mobsf(file_path, filename):
    """Upload file to MobSF for analysis."""
    try:
        print(f"DEBUG: Uploading {filename} to MobSF")
        upload_url = f"{MOBSF_BASE_URL}/api/v1/upload"
        
        with open(file_path, 'rb') as f:
            files = {'file': (filename, f, 'application/vnd.android.package-archive')}
            response = requests.post(upload_url, files=files, headers=MOBSF_HEADERS, timeout=120)
        
        print(f"DEBUG: Upload response status: {response.status_code}")
        
        if response.status_code == 200:
            result = response.json()
            print(f"DEBUG: MobSF upload successful")
            return result
        else:
            print(f"ERROR: MobSF upload failed: {response.status_code} - {response.text}")
            return None
            
    except Exception as e:
        print(f"ERROR: MobSF upload exception: {e}")
        return None

def scan_with_mobsf(file_hash, scan_type="apk"):
    """Start MobSF scan analysis."""
    try:
        print(f"DEBUG: Starting MobSF scan for {file_hash}")
        scan_url = f"{MOBSF_BASE_URL}/api/v1/scan"
        data = {'hash': file_hash, 'scan_type': scan_type}
        
        response = requests.post(scan_url, data=data, headers=MOBSF_HEADERS, timeout=300)
        
        if response.status_code == 200:
            print(f"DEBUG: MobSF scan completed")
            return response.json()
        else:
            print(f"ERROR: MobSF scan failed: {response.status_code} - {response.text}")
            return None
            
    except Exception as e:
        print(f"ERROR: MobSF scan exception: {e}")
        return None

def store_mobsf_data(sha256, scan_result):
    """Store MobSF analysis data in database."""
    try:
        print(f"DEBUG: Storing MobSF data for {sha256}")
        conn = sqlite3.connect("virustotal.db", timeout=30)
        cur = conn.cursor()
        
        # Extract main analysis data
        app_name = scan_result.get('app_name', '')
        package_name = scan_result.get('package_name', '')
        version_name = scan_result.get('version_name', '')
        version_code = scan_result.get('version_code', '')
        min_sdk = scan_result.get('min_sdk_version', '')
        target_sdk = scan_result.get('target_sdk_version', '')
        max_sdk = scan_result.get('max_sdk_version', '')
        platform = scan_result.get('platform', '')
        
        # Check if banking-related
        is_banking = is_banking_related(app_name, package_name)
        
        # Extract certificate info
        certificate_analysis = scan_result.get('certificate_analysis', {})
        signing_status = "Signed" if certificate_analysis else "Unsigned"
        developer_display_name = ""
        
        if certificate_analysis:
            subject = certificate_analysis.get('subject', '')
            if 'CN=' in subject:
                cn_start = subject.find('CN=') + 3
                cn_end = subject.find(',', cn_start)
                if cn_end == -1:
                    cn_end = len(subject)
                developer_display_name = subject[cn_start:cn_end].strip()
        
        # Store main analysis
        cur.execute("""
            INSERT OR REPLACE INTO mobsf_analysis(
                sha256, package_name, app_name, developer_display_name, version_name, version_code,
                min_sdk, target_sdk, max_sdk, platform, signing_status, certificate_info, is_banking_related
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            sha256, package_name, app_name, developer_display_name, version_name, version_code,
            min_sdk, target_sdk, max_sdk, platform, signing_status, json.dumps(certificate_analysis), is_banking
        ))
        
        # Store certificate data
        cur.execute("DELETE FROM mobsf_certificates WHERE sha256 = ?", (sha256,))
        if certificate_analysis:
            cur.execute("""
                INSERT INTO mobsf_certificates(
                    sha256, subject_dn, issuer_dn, serial_number, signature_algorithm,
                    valid_from, valid_until, common_name, organization
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                sha256,
                certificate_analysis.get('subject', ''),
                certificate_analysis.get('issuer', ''),
                certificate_analysis.get('serial_number', ''),
                certificate_analysis.get('signature_algorithm', ''),
                certificate_analysis.get('valid_from', ''),
                certificate_analysis.get('valid_until', ''),
                developer_display_name,
                certificate_analysis.get('organization', '')
            ))
        
        # Store permissions
        cur.execute("DELETE FROM mobsf_permissions WHERE sha256 = ?", (sha256,))
        permissions = scan_result.get('permissions', {})
        permission_names = []
        
        for perm_name, perm_details in permissions.items():
            is_suspicious = 1 if perm_name in SUSPICIOUS_PERMISSIONS else 0
            description = perm_details.get('description', '') if isinstance(perm_details, dict) else str(perm_details)
            protection_level = perm_details.get('protection_level', '') if isinstance(perm_details, dict) else ''
            
            cur.execute("""
                INSERT INTO mobsf_permissions(sha256, permission_name, description, protection_level, is_suspicious)
                VALUES (?, ?, ?, ?, ?)
            """, (sha256, perm_name, description, protection_level, is_suspicious))
            permission_names.append(perm_name)
        
        # Store security issues
        cur.execute("DELETE FROM mobsf_security_issues WHERE sha256 = ?", (sha256,))
        security_issues = []
        
        # Extract security issues from different sections
        code_analysis = scan_result.get('code_analysis', {})
        for issue_type, issues in code_analysis.items():
            if isinstance(issues, list):
                for issue in issues:
                    if isinstance(issue, dict):
                        cur.execute("""
                            INSERT INTO mobsf_security_issues(
                                sha256, issue_type, severity, title, description, file_path
                            ) VALUES (?, ?, ?, ?, ?, ?)
                        """, (
                            sha256, 'code_analysis', issue.get('severity', 'Medium'),
                            issue.get('title', issue_type), issue.get('description', ''),
                            issue.get('file', '')
                        ))
                        security_issues.append(issue)
        
        # Calculate risk score
        risk_score = calculate_risk_score(permission_names, security_issues, is_banking)
        
        # Update risk score
        cur.execute("UPDATE mobsf_analysis SET risk_score = ? WHERE sha256 = ?", (risk_score, sha256))
        
        # Store report data
        security_score = scan_result.get('security_score', 0)
        security_grade = scan_result.get('security_grade', 'Unknown')
        
        cur.execute("""
            INSERT OR REPLACE INTO mobsf_reports(
                sha256, security_score, security_grade, findings_summary,
                code_analysis, binary_analysis, file_analysis, network_analysis
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            sha256, security_score, security_grade,
            json.dumps(scan_result.get('findings', {})),
            json.dumps(scan_result.get('code_analysis', {})),
            json.dumps(scan_result.get('binary_analysis', {})),
            json.dumps(scan_result.get('file_analysis', {})),
            json.dumps(scan_result.get('network_analysis', {}))
        ))
        
        conn.commit()
        conn.close()
        print(f"DEBUG: MobSF data stored successfully")
        return True
        
    except Exception as e:
        print(f"ERROR: Failed to store MobSF data: {e}")
        import traceback
        traceback.print_exc()
        return False

def store_file_data(sha256, filename, upload_data, details_data, behaviors_data, relations_data, comments_data):
    """Store all VirusTotal data in database."""
    try:
        conn = sqlite3.connect("virustotal.db", timeout=30)
        cur = conn.cursor()
        
        # Extract file metadata
        md5 = details_data.get("md5")
        sha1 = details_data.get("sha1")
        size = details_data.get("size")
        type_description = details_data.get("type_description")
        magic = details_data.get("magic")
        meaningful_name = details_data.get("meaningful_name")
        reputation = details_data.get("reputation")
        first_submission_date = details_data.get("first_submission_date")
        last_modification_date = details_data.get("last_modification_date")
        times_submitted = details_data.get("times_submitted")
        total_votes = details_data.get("total_votes", {}) or {}
        total_votes_harmless = total_votes.get("harmless")
        total_votes_malicious = total_votes.get("malicious")
        
        # Store file metadata
        cur.execute("""
            INSERT OR REPLACE INTO files(
                sha256, filename, size, type_description, md5, sha1, magic, meaningful_name,
                reputation, first_submission_date, last_modification_date, times_submitted,
                total_votes_harmless, total_votes_malicious
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            sha256, filename, size, type_description, md5, sha1, magic, meaningful_name,
            reputation, first_submission_date, last_modification_date, times_submitted,
            total_votes_harmless, total_votes_malicious
        ))
        
        # Store analysis stats
        stats = details_data.get("last_analysis_stats", {}) or {}
        harmless = stats.get("harmless", 0)
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        timeout = stats.get("timeout", 0)
        
        # Determine verdict
        if malicious > 0:
            verdict = "Malicious"
        elif suspicious > 0:
            verdict = "Suspicious"
        elif harmless > 0:
            verdict = "Harmless"
        else:
            verdict = "Unknown"
        
        cur.execute("""
            INSERT OR REPLACE INTO analysis_stats(
                sha256, harmless, malicious, suspicious, undetected, timeout, verdict
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (sha256, harmless, malicious, suspicious, undetected, timeout, verdict))
        
        # Store engine detections
        cur.execute("DELETE FROM detections WHERE sha256 = ?", (sha256,))
        engines = details_data.get("last_analysis_results", {}) or {}
        for engine_key, result in engines.items():
            cur.execute("""
                INSERT INTO detections(sha256, engine_name, category, result, method, engine_version, engine_update)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                sha256,
                result.get("engine_name") or engine_key,
                result.get("category"),
                result.get("result"),
                result.get("method"),
                result.get("engine_version"),
                result.get("engine_update")
            ))
        
        conn.commit()
        conn.close()
        return True
        
    except Exception as e:
        print(f"ERROR: Failed to store VT data: {e}")
        return False

# ==============================
# 🌐 Routes
# ==============================
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/scan", methods=["POST"])
def scan_file():
    """Upload file to both VirusTotal and MobSF for comprehensive analysis."""
    try:
        if "apkfile" not in request.files:
            return jsonify({"error": "No file uploaded"}), 400
        
        file = request.files["apkfile"]
        if file.filename == "":
            return jsonify({"error": "No file selected"}), 400
        
        print(f"DEBUG: Processing file: {file.filename}")
        
        # Calculate SHA256
        sha256 = get_sha256(file)
        print(f"DEBUG: File SHA256: {sha256}")
        
        # Save file temporarily for MobSF
        temp_dir = tempfile.gettempdir()
        safe_filename = "".join(c for c in file.filename if c.isalnum() or c in (' ', '.', '_', '-'))
        temp_file_path = os.path.join(temp_dir, safe_filename)
        
        try:
            file.save(temp_file_path)
            print(f"DEBUG: File saved to {temp_file_path}")
        except Exception as save_error:
            print(f"ERROR: Failed to save file: {save_error}")
            return jsonify({"error": f"Failed to save uploaded file: {str(save_error)}"}), 500
        
        file.seek(0)  # Reset for VirusTotal upload
        
        # Initialize results
        vt_success = False
        mobsf_success = False
        
        # ===== VirusTotal Analysis =====
        try:
            print("DEBUG: Starting VirusTotal analysis...")
            url_upload = "https://www.virustotal.com/api/v3/files"
            upload_resp = requests.post(url_upload, headers=VT_HEADERS, files={"file": (file.filename, file)})
            
            if upload_resp.status_code == 200:
                upload_json = upload_resp.json()
                print(f"DEBUG: VT Upload successful")
                
                # Poll for analysis completion
                analysis_id = upload_json.get("data", {}).get("id")
                if analysis_id:
                    poll_result = poll_analysis(analysis_id)
                
                # Get comprehensive VirusTotal data
                url_details = f"https://www.virustotal.com/api/v3/files/{sha256}"
                details_resp = requests.get(url_details, headers=VT_HEADERS)
                
                if details_resp.status_code == 200:
                    details_json = details_resp.json()
                    details_data = details_json.get("data", {}).get("attributes", {})
                    
                    # Store VirusTotal data
                    vt_success = store_file_data(
                        sha256, file.filename, upload_json, details_data, [], [], []
                    )
                    print(f"DEBUG: VirusTotal analysis completed: {vt_success}")
                    
        except Exception as e:
            print(f"ERROR: VirusTotal analysis failed: {e}")
        
        # ===== MobSF Analysis =====
        try:
            print("DEBUG: Starting MobSF analysis...")
            
            if not check_mobsf_status():
                raise Exception("MobSF server is not accessible")
            
            # Upload to MobSF
            mobsf_upload_result = upload_to_mobsf(temp_file_path, file.filename)
            
            if mobsf_upload_result and mobsf_upload_result.get('hash'):
                file_hash = mobsf_upload_result['hash']
                print(f"DEBUG: MobSF file hash: {file_hash}")
                
                # Start scan
                scan_result = scan_with_mobsf(file_hash)
                
                if scan_result:
                    # Store MobSF data
                    mobsf_success = store_mobsf_data(sha256, scan_result)
                    print(f"DEBUG: MobSF analysis completed: {mobsf_success}")
                else:
                    print("ERROR: MobSF scan returned no results")
            else:
                print("ERROR: MobSF upload failed")
                
        except Exception as e:
            print(f"ERROR: MobSF analysis failed: {e}")
            import traceback
            traceback.print_exc()
        
        # Clean up temp file
        try:
            if os.path.exists(temp_file_path):
                os.remove(temp_file_path)
                print(f"DEBUG: Cleaned up temp file")
        except Exception as cleanup_error:
            print(f"WARNING: Failed to cleanup temp file: {cleanup_error}")
        
        # Prepare response
        if vt_success or mobsf_success:
            conn = sqlite3.connect("virustotal.db", timeout=30)
            cur = conn.cursor()
            
            # Get results for response
            cur.execute("SELECT verdict, malicious, suspicious, harmless FROM analysis_stats WHERE sha256 = ?", (sha256,))
            vt_stats = cur.fetchone()
            
            cur.execute("SELECT app_name, package_name, developer_display_name, signing_status, is_banking_related, risk_score FROM mobsf_analysis WHERE sha256 = ?", (sha256,))
            mobsf_info = cur.fetchone()
            
            cur.execute("SELECT security_score, security_grade FROM mobsf_reports WHERE sha256 = ?", (sha256,))
            security_info = cur.fetchone()
            
            conn.close()
            
            response_data = {
                "status": "Success",
                "sha256": sha256,
                "analyses_completed": []
            }
            
            if vt_success and vt_stats:
                response_data["analyses_completed"].append("VirusTotal")
                response_data["vt_verdict"] = vt_stats[0]
                response_data["vt_stats"] = {
                    "malicious": vt_stats[1] or 0,
                    "suspicious": vt_stats[2] or 0,
                    "harmless": vt_stats[3] or 0
                }
            
            if mobsf_success and mobsf_info:
                response_data["analyses_completed"].append("MobSF")
                response_data["mobsf_info"] = {
                    "app_name": mobsf_info[0],
                    "package_name": mobsf_info[1],
                    "developer": mobsf_info[2],
                    "signing_status": mobsf_info[3],
                    "is_banking_related": bool(mobsf_info[4]),
                    "risk_score": mobsf_info[5] or 0
                }
                
                if security_info:
                    response_data["mobsf_info"]["security_score"] = security_info[0]
                    response_data["mobsf_info"]["security_grade"] = security_info[1]
            
            return jsonify(response_data)
        else:
            return jsonify({"error": "Both VirusTotal and MobSF analysis failed"}), 500
            
    except Exception as e:
        print(f"ERROR in scan_file: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({"error": f"Internal server error: {str(e)}"}), 500

@app.route("/results")
def get_results():
    """Get all scan results as JSON with both VirusTotal and MobSF data."""
    try:
        conn = sqlite3.connect("virustotal.db", timeout=30)
        cur = conn.cursor()
        
        cur.execute("""
            SELECT f.sha256, f.filename, f.size, f.type_description, f.md5, f.sha1,
                   s.malicious, s.suspicious, s.harmless, s.undetected, s.timeout, s.verdict,
                   f.reputation, f.meaningful_name, f.upload_date,
                   m.app_name, m.package_name, m.developer_display_name, m.signing_status,
                   m.version_name, m.min_sdk, m.target_sdk, m.is_banking_related, m.risk_score,
                   r.security_score, r.security_grade,
                   c.common_name, c.organization, c.valid_from, c.valid_until
            FROM files f
            LEFT JOIN analysis_stats s ON f.sha256 = s.sha256
            LEFT JOIN mobsf_analysis m ON f.sha256 = m.sha256
            LEFT JOIN mobsf_reports r ON f.sha256 = r.sha256
            LEFT JOIN mobsf_certificates c ON f.sha256 = c.sha256
            ORDER BY f.upload_date DESC
        """)
        
        rows = cur.fetchall()
        conn.close()
        
        results = []
        for r in rows:
            results.append({
                "sha256": r[0],
                "filename": r[1],
                "size": r[2],
                "type_description": r[3],
                "md5": r[4],
                "sha1": r[5],
                "malicious": r[6] or 0,
                "suspicious": r[7] or 0,
                "harmless": r[8] or 0,
                "undetected": r[9] or 0,
                "timeout": r[10] or 0,
                "verdict": r[11] or "Unknown",
                "reputation": r[12],
                "meaningful_name": r[13],
                "upload_date": r[14],
                "app_name": r[15],
                "package_name": r[16],
                "developer_display_name": r[17],
                "signing_status": r[18],
                "version_name": r[19],
                "min_sdk": r[20],
                "target_sdk": r[21],
                "is_banking_related": bool(r[22]) if r[22] is not None else False,
                "risk_score": r[23] or 0,
                "security_score": r[24],
                "security_grade": r[25],
                "certificate_common_name": r[26],
                "certificate_organization": r[27],
                "certificate_valid_from": r[28],
                "certificate_valid_until": r[29]
            })
        
        return jsonify(results)
        
    except Exception as e:
        return jsonify({"error": f"Database error: {str(e)}"}), 500

@app.route("/results/view")
def view_results():
    """HTML view of all scan results with both VirusTotal and MobSF data."""
    try:
        conn = sqlite3.connect("virustotal.db", timeout=30)
        cur = conn.cursor()
        
        cur.execute("""
            SELECT f.sha256, f.filename, f.size, f.type_description, f.md5, f.sha1,
                   s.malicious, s.suspicious, s.harmless, s.undetected, s.timeout, s.verdict,
                   f.reputation, f.meaningful_name, f.upload_date,
                   m.app_name, m.package_name, m.developer_display_name, m.signing_status,
                   m.version_name, m.min_sdk, m.target_sdk, m.is_banking_related, m.risk_score,
                   r.security_score, r.security_grade,
                   c.common_name, c.organization, c.valid_from, c.valid_until
            FROM files f
            LEFT JOIN analysis_stats s ON f.sha256 = s.sha256
            LEFT JOIN mobsf_analysis m ON f.sha256 = m.sha256
            LEFT JOIN mobsf_reports r ON f.sha256 = r.sha256
            LEFT JOIN mobsf_certificates c ON f.sha256 = c.sha256
            ORDER BY f.upload_date DESC
        """)
        
        rows = cur.fetchall()
        conn.close()
        
        results = []
        for r in rows:
            results.append({
                "sha256": r[0],
                "filename": r[1],
                "size": r[2],
                "type_description": r[3],
                "md5": r[4],
                "sha1": r[5],
                "malicious": r[6] or 0,
                "suspicious": r[7] or 0,
                "harmless": r[8] or 0,
                "undetected": r[9] or 0,
                "timeout": r[10] or 0,
                "verdict": r[11] or "Unknown",
                "reputation": r[12],
                "meaningful_name": r[13],
                "upload_date": r[14],
                "app_name": r[15],
                "package_name": r[16],
                "developer_display_name": r[17],
                "signing_status": r[18],
                "version_name": r[19],
                "min_sdk": r[20],
                "target_sdk": r[21],
                "is_banking_related": bool(r[22]) if r[22] is not None else False,
                "risk_score": r[23] or 0,
                "security_score": r[24],
                "security_grade": r[25],
                "certificate_common_name": r[26],
                "certificate_organization": r[27],
                "certificate_valid_from": r[28],
                "certificate_valid_until": r[29]
            })
        
        return render_template("results.html", results=results)
        
    except Exception as e:
        return f"Database error: {str(e)}", 500

@app.route("/file/<sha256>")
def file_details(sha256):
    """Get detailed information for a specific file including comprehensive MobSF data."""
    try:
        conn = sqlite3.connect("virustotal.db", timeout=30)
        cur = conn.cursor()
        
        # File info with VirusTotal data
        cur.execute("""
            SELECT f.*, s.verdict, s.malicious, s.suspicious, s.harmless, s.undetected, s.timeout
            FROM files f
            LEFT JOIN analysis_stats s ON f.sha256 = s.sha256
            WHERE f.sha256 = ?
        """, (sha256,))
        
        file_row = cur.fetchone()
        if not file_row:
            return jsonify({"error": "File not found"}), 404
        
        # MobSF analysis data
        cur.execute("SELECT * FROM mobsf_analysis WHERE sha256 = ?", (sha256,))
        mobsf_row = cur.fetchone()
        
        # MobSF certificate data
        cur.execute("SELECT * FROM mobsf_certificates WHERE sha256 = ?", (sha256,))
        certificate_row = cur.fetchone()
        
        # MobSF permissions
        cur.execute("SELECT permission_name, description, protection_level, is_suspicious FROM mobsf_permissions WHERE sha256 = ?", (sha256,))
        permissions = cur.fetchall()
        
        # MobSF security issues
        cur.execute("""
            SELECT issue_type, severity, title, description, file_path, line_number
            FROM mobsf_security_issues WHERE sha256 = ?
            ORDER BY severity, issue_type
        """, (sha256,))
        security_issues = cur.fetchall()
        
        # VirusTotal detections
        cur.execute("""
            SELECT engine_name, category, result, method, engine_version, engine_update
            FROM detections WHERE sha256 = ?
            ORDER BY engine_name
        """, (sha256,))
        detections = cur.fetchall()
        
        # MobSF report data
        cur.execute("SELECT * FROM mobsf_reports WHERE sha256 = ?", (sha256,))
        report_row = cur.fetchone()
        
        conn.close()
        
        result = {
            "file": {
                "sha256": file_row[0],
                "filename": file_row[1],
                "size": file_row[2],
                "type_description": file_row[3],
                "md5": file_row[4],
                "sha1": file_row[5],
                "magic": file_row[6],
                "meaningful_name": file_row[7],
                "reputation": file_row[8],
                "verdict": file_row[14] if len(file_row) > 14 else None,
                "malicious": file_row[15] if len(file_row) > 15 else 0,
                "suspicious": file_row[16] if len(file_row) > 16 else 0,
                "harmless": file_row[17] if len(file_row) > 17 else 0,
                "undetected": file_row[18] if len(file_row) > 18 else 0,
                "timeout": file_row[19] if len(file_row) > 19 else 0
            },
            "detections": [{
                "engine_name": d[0],
                "category": d[1],
                "result": d[2],
                "method": d[3],
                "engine_version": d[4],
                "engine_update": d[5]
            } for d in detections]
        }
        
        # Add MobSF data if available
        if mobsf_row:
            result["mobsf"] = {
                "package_name": mobsf_row[1],
                "app_name": mobsf_row[2],
                "developer_display_name": mobsf_row[3],
                "version_name": mobsf_row[4],
                "version_code": mobsf_row[5],
                "min_sdk": mobsf_row[6],
                "target_sdk": mobsf_row[7],
                "max_sdk": mobsf_row[8],
                "platform": mobsf_row[9],
                "signing_status": mobsf_row[11],
                "is_banking_related": bool(mobsf_row[13]) if mobsf_row[13] is not None else False,
                "risk_score": mobsf_row[14] or 0
            }
        
        # Add certificate data if available
        if certificate_row:
            result["certificate"] = {
                "subject_dn": certificate_row[5],
                "issuer_dn": certificate_row[6],
                "serial_number": certificate_row[7],
                "signature_algorithm": certificate_row[8],
                "valid_from": certificate_row[11],
                "valid_until": certificate_row[12],
                "common_name": certificate_row[17],
                "organization": certificate_row[18]
            }
        
        if permissions:
            result["permissions"] = [{
                "name": p[0],
                "description": p[1],
                "protection_level": p[2],
                "is_suspicious": bool(p[3])
            } for p in permissions]
        
        if security_issues:
            result["security_issues"] = [{
                "type": s[0],
                "severity": s[1],
                "title": s[2],
                "description": s[3],
                "file_path": s[4],
                "line_number": s[5]
            } for s in security_issues]
        
        # Add comprehensive MobSF report data
        if report_row:
            result["mobsf_report"] = {
                "security_score": report_row[1],
                "security_grade": report_row[2]
            }
        
        return jsonify(result)
        
    except Exception as e:
        return jsonify({"error": f"Database error: {str(e)}"}), 500

@app.route("/file/<sha256>/view")
def file_details_view(sha256):
    """HTML view of detailed file analysis."""
    try:
        # Get the JSON data
        response = file_details(sha256)
        if isinstance(response, tuple):  # Error response
            return response[0], response[1]
        
        data = response.get_json()
        return render_template("file_details.html", data=data, sha256=sha256)
        
    except Exception as e:
        return f"Error: {str(e)}", 500

@app.route("/debug/db")
def debug_db():
    """Debug route to check database contents."""
    try:
        conn = sqlite3.connect("virustotal.db", timeout=30)
        cur = conn.cursor()
        
        tables = {}
        table_names = ["files", "analysis_stats", "detections", "mobsf_analysis", 
                      "mobsf_permissions", "mobsf_reports", "mobsf_security_issues", 
                      "mobsf_certificates"]
        
        for table in table_names:
            cur.execute(f"SELECT COUNT(*) FROM {table}")
            tables[table] = cur.fetchone()[0]
        
        conn.close()
        return jsonify({"table_counts": tables})
        
    except Exception as e:
        return jsonify({"error": f"Debug error: {str(e)}"}), 500

@app.route("/debug/mobsf")
def debug_mobsf():
    """Debug MobSF connectivity and recent scans."""
    try:
        # Test connectivity
        health_check = check_mobsf_status()
        
        # Check recent scans from database
        conn = sqlite3.connect("virustotal.db", timeout=30)
        cur = conn.cursor()
        
        cur.execute("SELECT COUNT(*) FROM mobsf_analysis")
        mobsf_count = cur.fetchone()[0]
        
        cur.execute("SELECT COUNT(*) FROM mobsf_permissions")
        permissions_count = cur.fetchone()[0]
        
        cur.execute("SELECT COUNT(*) FROM mobsf_reports")
        reports_count = cur.fetchone()[0]
        
        cur.execute("SELECT COUNT(*) FROM mobsf_certificates")
        certificates_count = cur.fetchone()[0]
        
        # Get latest MobSF analysis
        cur.execute("""
            SELECT app_name, package_name, developer_display_name, signing_status, is_banking_related, risk_score
            FROM mobsf_analysis ORDER BY rowid DESC LIMIT 5
        """)
        recent_analyses = cur.fetchall()
        
        conn.close()
        
        return jsonify({
            "mobsf_server_status": "online" if health_check else "offline",
            "mobsf_base_url": MOBSF_BASE_URL,
            "api_key_prefix": MOBSF_API_KEY[:8] + "...",
            "database_counts": {
                "mobsf_analysis": mobsf_count,
                "mobsf_permissions": permissions_count,
                "mobsf_reports": reports_count,
                "mobsf_certificates": certificates_count
            },
            "recent_analyses": [{
                "app_name": r[0],
                "package_name": r[1],
                "developer": r[2],
                "signing_status": r[3],
                "is_banking_related": bool(r[4]) if r[4] is not None else False,
                "risk_score": r[5] or 0
            } for r in recent_analyses]
        })
        
    except Exception as e:
        return jsonify({"error": f"Debug error: {str(e)}"}), 500

if __name__ == "__main__":
    print("DEBUG: Starting Fake Banking APK Detector")
    print("Make sure MobSF is running on http://localhost:8000")
    app.run(debug=True, port=5000)
