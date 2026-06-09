import os
import sys
import subprocess
import json
import re

def parse_strace(log_path):
    """
    Parses the strace log file to extract key syscall groups:
    - Files opened/written
    - Sockets created/connected
    - Child processes spawned
    """
    files_accessed = set()
    processes_spawned = []
    network_calls = []
    anomalies = []

    if not os.path.exists(log_path):
        return {
            "files_accessed": [],
            "processes_spawned": [],
            "network_calls": [],
            "anomalies": ["Strace log file was not generated."]
        }

    # Common patterns in strace lines
    # openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3
    # connect(3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("127.0.0.1")}, 16) = -1
    # execve("/bin/sh", ["/bin/sh", "-c", "ls"], 0x7ffd9f8e4bf0 /* 5 vars */) = 0
    # clone(child_stack=NULL, flags=CLONE_VM|CLONE_VFORK|SIGCHLD) = 12
    
    with open(log_path, "r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            
            # File system calls
            file_match = re.search(r'(?:openat|open|creat)\([^,]+,\s*"([^"]+)"', line)
            if file_match:
                path = file_match.group(1)
                # Ignore standard system library paths to focus on user/suspicious activity
                if not any(path.startswith(p) for p in ["/lib", "/usr/lib", "/etc/ld.so", "/proc", "/sys", "/dev/null"]):
                    files_accessed.add(path)

            # Exec/process spawning calls
            exec_match = re.search(r'execve\("([^"]+)"', line)
            if exec_match:
                cmd = exec_match.group(1)
                processes_spawned.append(cmd)
                
            clone_match = re.search(r'clone\(', line)
            if clone_match:
                processes_spawned.append("fork/clone process")

            # Network calls
            if "connect(" in line:
                # Resolve address details if printed
                ip_match = re.search(r'sin_addr=inet_addr\("([^"]+)"\)', line)
                port_match = re.search(r'sin_port=htons\((\d+)\)', line)
                
                ip = ip_match.group(1) if ip_match else "unknown"
                port = port_match.group(1) if port_match else "unknown"
                
                network_calls.append({"ip": ip, "port": port, "raw": line})

            # Check for generic errors or anomalies
            if "permission denied" in line.lower() or "EACCES" in line:
                anomalies.append(f"Permission denied error: {line}")

    return {
        "files_accessed": list(files_accessed),
        "processes_spawned": processes_spawned,
        "network_calls": network_calls,
        "anomalies": anomalies
    }

def run_dynamic_analysis(file_path):
    if not os.path.exists(file_path):
        return {"error": "File not found"}

    # Prepare trace execution commands
    # We copy the target file to a working sandbox directory
    sandbox_dir = "/tmp/sandbox"
    os.makedirs(sandbox_dir, exist_ok=True)
    
    target_name = os.path.basename(file_path)
    sandbox_file = os.path.join(sandbox_dir, target_name)
    
    # Copy the file
    try:
        with open(file_path, "rb") as fsrc:
            with open(sandbox_file, "wb") as fdst:
                fdst.write(fsrc.read())
        os.chmod(sandbox_file, 0o755)
    except Exception as e:
        return {"error": f"Failed to setup sandbox environment: {str(e)}"}

    strace_log = "/tmp/strace.log"
    
    # Run the file inside strace as 'sandbox' low privilege user
    # Wrap in timeout to prevent hanging on shells or loops
    # command: timeout 5s strace -f -q -s 1024 -e trace=file,desc,process,network -o /tmp/strace.log su sandbox -s /bin/sh -c <sandbox_file>
    cmd = [
        "timeout", "5",
        "strace", "-f", "-q", "-s", "1024",
        "-e", "trace=file,desc,process,network",
        "-o", strace_log,
        "su", "sandbox", "-s", "/bin/sh", "-c", sandbox_file
    ]

    # Run command
    try:
        process = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        execution_completed = (process.returncode != 124) # timeout returncode is 124
    except Exception as e:
        return {"error": f"Failed to execute strace wrapper: {str(e)}"}

    # Parse trace output
    trace_details = parse_strace(strace_log)

    # Determine risk score based on actual traced actions
    risk_score = 0
    findings = []

    if not execution_completed:
        risk_score += 20
        findings.append("Execution timed out (5s limit reached - program did not exit voluntarily)")

    # 1. Process spawns analysis
    if len(trace_details["processes_spawned"]) > 0:
        # Check for spawning shells
        shell_spawns = [cmd for cmd in trace_details["processes_spawned"] if any(s in cmd for s in ["sh", "bash", "ash", "zsh", "cmd.exe"])]
        if len(shell_spawns) > 0:
            risk_score += 40
            findings.append(f"Spawning shell interfaces: {', '.join(shell_spawns)}")
        else:
            risk_score += 15
            findings.append(f"Spawned child processes: {', '.join(trace_details['processes_spawned'])}")

    # 2. File accesses analysis
    suspicious_file_accesses = []
    for path in trace_details["files_accessed"]:
        if any(p in path for p in ["/etc/passwd", "/etc/shadow", "/etc/hosts", "/root", ".ssh"]):
            suspicious_file_accesses.append(path)
            
    if len(suspicious_file_accesses) > 0:
        risk_score += 30
        findings.append(f"Suspicious files accessed: {', '.join(suspicious_file_accesses)}")
        
    if len(trace_details["files_accessed"]) > 0:
        findings.append(f"Accessed {len(trace_details['files_accessed'])} files on filesystem")

    # 3. Network calls analysis
    if len(trace_details["network_calls"]) > 0:
        risk_score += 30
        net_desc = [f"{c['ip']}:{c['port']}" for c in trace_details["network_calls"]]
        findings.append(f"Outbound network connections: {', '.join(net_desc)}")

    # Cleanup sandbox files
    try:
        os.remove(sandbox_file)
        if os.path.exists(strace_log):
            os.remove(strace_log)
    except:
        pass

    # Compute verdict
    verdict = "CLEAN"
    if risk_score >= 50:
        verdict = "MALICIOUS"
    elif risk_score >= 15:
        verdict = "SUSPICIOUS"

    return {
        "file_name": target_name,
        "risk_score": risk_score,
        "verdict": verdict,
        "execution_timeout": not execution_completed,
        "findings": findings,
        "syscall_summary": trace_details
    }

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({"error": "No file path provided"}))
        sys.exit(1)
        
    file_path = sys.argv[1]
    result = run_dynamic_analysis(file_path)
    print(json.dumps(result, indent=2))
