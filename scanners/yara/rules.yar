rule Generic_Malware_Strings {
    meta:
        description = "Detects highly suspicious keywords common in cyber payloads and reverse shells"
        author = "Antigravity Scanner"
        severity = "High"
    strings:
        $s1 = "reverse_shell" ascii wide nocase
        $s2 = "keylogger" ascii wide nocase
        $s3 = "cryptominer" ascii wide nocase
        $s4 = "exec(base64" ascii wide nocase
        $s5 = "/etc/passwd" ascii wide nocase
        $s6 = "/etc/shadow" ascii wide nocase
        $s7 = "bypass_uac" ascii wide nocase
    condition:
        any of them
}

rule Suspicious_Script_Exec {
    meta:
        description = "Detects hidden scripting execution commands inside documents or text files"
        severity = "Medium"
    strings:
        $p1 = "WScript.Shell" ascii wide nocase
        $p2 = "powershell.exe -nop -w hidden" ascii wide nocase
        $p3 = "cmd.exe /c" ascii wide nocase
        $p4 = "/bin/bash -i" ascii wide nocase
    condition:
        any of them
}

rule Executable_Disguise {
    meta:
        description = "Detects MZ header signature in non-executable files"
        severity = "Critical"
    strings:
        $mz = { 4d 5a } // MZ header
    condition:
        $mz at 0
}
