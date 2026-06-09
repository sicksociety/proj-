import os
import sys
import hashlib
import json
import mimetypes
import re

def compute_hashes(file_path):
    md5_hash = hashlib.md5()
    sha256_hash = hashlib.sha256()
    
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            md5_hash.update(byte_block)
            sha256_hash.update(byte_block)
            
    return md5_hash.hexdigest(), sha256_hash.hexdigest()

def extract_strings(file_path, min_len=4):
    """Real ASCII string extraction similar to the strings utility."""
    strings = []
    try:
        with open(file_path, "rb") as f:
            content = f.read(10 * 1024 * 1024) # Limit to first 10MB
            
            # Find printable ASCII characters
            ascii_strings = re.findall(b"[ -~]{" + bytes(str(min_len), 'ascii') + b",}", content)
            for s in ascii_strings:
                try:
                    decoded = s.decode('ascii').strip()
                    if decoded:
                        strings.append(decoded)
                except:
                    continue
    except Exception as e:
        pass
    return list(set(strings))[:500] # Limit to 500 strings for report efficiency

def scan_file(file_path):
    if not os.path.exists(file_path):
        return {"error": "File not found"}

    file_size = os.path.getsize(file_path)
    file_name = os.path.basename(file_path)
    
    mime_type, _ = mimetypes.guess_type(file_path)
    if not mime_type:
        mime_type = "application/octet-stream"

    md5, sha256 = compute_hashes(file_path)

    # Read binary bytes
    is_binary = False
    is_elf = False
    is_pe = False
    try:
        with open(file_path, "rb") as f:
            header = f.read(4)
            is_binary = b"\x00" in header or any(b > 127 for b in header)
            is_elf = header.startswith(b"\x7fELF")
            is_pe = header.startswith(b"MZ")
    except Exception as e:
        return {"error": f"Error reading file headers: {str(e)}"}

    extracted = extract_strings(file_path)

    # Look for signature keywords in extracted strings
    suspicious_keywords = {
        "eval\\(": "Dynamic code execution (eval)",
        "exec\\(": "Dynamic code execution (exec)",
        "system\\(": "Shell command invocation (system)",
        "popen\\(": "Pipe command invocation (popen)",
        "subprocess": "Subprocess invocation",
        "socket": "Network socket creation",
        "connect": "Network connect instruction",
        "powershell": "PowerShell invocation",
        "cmd.exe": "Windows CMD invocation",
        "/bin/sh": "Shell script interpreter",
        "/bin/bash": "Bash script interpreter",
        "wget": "Outbound downloader (wget)",
        "curl": "Outbound downloader (curl)",
        "reverse_shell": "Reverse shell signature",
        "keylogger": "Keylogger signature",
        "cryptominer": "Cryptomining signature",
        "base64.b64decode": "Base64 decode invocation",
        "rot13": "Rot13 obfuscation invocation"
    }

    matched_indicators = []
    for pattern, description in suspicious_keywords.items():
        # Match pattern as case-insensitive substring in any of the extracted strings
        regex = re.compile(pattern, re.IGNORECASE)
        for s in extracted:
            if regex.search(s):
                matched_indicators.append(description)
                break

    # Determine risk indicators
    risk_score = 0
    findings = []
    
    if len(matched_indicators) > 0:
        risk_score += min(len(matched_indicators) * 15, 60)
        findings.append(f"Suspicious strings/APIs detected: {', '.join(matched_indicators)}")
    
    if is_elf:
        findings.append("File format: Linux Executable (ELF)")
        risk_score += 10
    elif is_pe:
        findings.append("File format: Windows Executable (PE)")
        risk_score += 10

    if is_binary and (mime_type.startswith("text/") or file_name.endswith(".txt")):
        risk_score += 40
        findings.append("Executable binary disguised as a text file")

    if file_size > 100 * 1024 * 1024:
        risk_score += 10
        findings.append("Large file size (> 100MB)")

    verdict = "CLEAN"
    if risk_score >= 60:
        verdict = "MALICIOUS"
    elif risk_score >= 20:
        verdict = "SUSPICIOUS"

    return {
        "file_name": file_name,
        "file_size": file_size,
        "mime_type": mime_type,
        "md5": md5,
        "sha256": sha256,
        "is_binary": is_binary,
        "is_elf": is_elf,
        "is_pe": is_pe,
        "risk_score": risk_score,
        "verdict": verdict,
        "findings": findings,
        "strings_sample": extracted[:50] # Send a small sample back
    }

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({"error": "No file path provided"}))
        sys.exit(1)
        
    file_path = sys.argv[1]
    result = scan_file(file_path)
    print(json.dumps(result, indent=2))
