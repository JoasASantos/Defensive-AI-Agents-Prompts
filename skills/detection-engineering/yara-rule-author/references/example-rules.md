# Example YARA Rules (annotated)

Examples 1 and 2 are generic hunting rules usable as-is after goodware testing. Example 3 is a **template
for a fictional family** ("FooLoader") showing structure only; its strings/bytes are placeholders and must
be replaced with values from real samples.

---

## 1. Suspicious Windows shortcut (LNK) launching a script interpreter

```yara
rule SUSP_LNK_Interpreter_Download_Cradle_20261220
{
    meta:
        author       = "BlueTeamSkills"
        date         = "2026-12-20"
        version      = "1.0"
        description  = "LNK file whose embedded command line invokes a script interpreter with download or encoded-command arguments"
        reference    = "https://attack.mitre.org/techniques/T1204/002/"
        scan_context = "file"
        score        = 65
        mitre_attack = "T1204.002, T1059.001"
        status       = "test"

    strings:
        // Interpreters (LNK string data is usually UTF-16LE)
        $i1 = "powershell" ascii wide nocase
        $i2 = "mshta" ascii wide nocase
        $i3 = "cmd.exe" ascii wide nocase
        $i4 = "wscript" ascii wide nocase
        $i5 = "conhost" ascii wide nocase
        // Suspicious argument fragments
        $a1 = "-enc" ascii wide nocase
        $a2 = "-encodedcommand" ascii wide nocase
        $a3 = "downloadstring" ascii wide nocase
        $a4 = "invoke-webrequest" ascii wide nocase
        $a5 = "frombase64string" ascii wide nocase
        $a6 = "http" ascii wide nocase
        $a7 = "-w hidden" ascii wide nocase
        $a8 = "-windowstyle hidden" ascii wide nocase

    condition:
        // ShellLinkHeader: HeaderSize 0x4C + LinkCLSID {00021401-0000-0000-C000-000000000046}
        uint32(0) == 0x0000004C
        and uint32(4) == 0x00021401
        and filesize < 100KB
        and 1 of ($i*)
        and 2 of ($a*)
}
```

Notes: legitimate admin shortcuts sometimes call PowerShell with `-w hidden`; requiring two argument
fragments cuts most of them. `nocase` is acceptable here because the rule is gated by the LNK header and a
small filesize. Expect FPs from IT login-script shortcuts; inspect `-s` output and add `$fp*` exclusions.

---

## 2. PHP webshell heuristic (input source + dangerous sink + obfuscation)

```yara
rule WEBSHELL_PHP_Generic_Eval_Input_20261220
{
    meta:
        author       = "BlueTeamSkills"
        date         = "2026-12-20"
        version      = "1.0"
        description  = "PHP file combining request input, code-execution sinks and decoding/obfuscation functions"
        reference    = "https://attack.mitre.org/techniques/T1505/003/"
        scan_context = "file"
        score        = 60
        mitre_attack = "T1505.003"
        status       = "experimental"

    strings:
        $php = "<?php" nocase
        $php_short = "<?=" 

        $in1 = "$_POST[" nocase
        $in2 = "$_GET[" nocase
        $in3 = "$_REQUEST[" nocase
        $in4 = "$_COOKIE[" nocase
        $in5 = "php://input" nocase
        $in6 = "getallheaders()" nocase

        $sink1 = /\beval\s{0,8}\(/ nocase
        $sink2 = /\bassert\s{0,8}\(/ nocase
        $sink3 = /\b(system|passthru|shell_exec|proc_open|popen)\s{0,8}\(/ nocase
        $sink4 = "create_function" nocase
        $sink5 = /preg_replace\s{0,8}\(\s{0,8}['"][^'"]{1,32}\/e['"]/ nocase

        $obf1 = "base64_decode" nocase
        $obf2 = "gzinflate" nocase
        $obf3 = "str_rot13" nocase
        $obf4 = "gzuncompress" nocase
        $obf5 = "strrev" nocase

        // Known benign frameworks that legitimately combine these (extend for your estate)
        $fp1 = "Copyright (c) Fabien Potencier"
        $fp2 = "@package WordPress"

    condition:
        filesize < 300KB
        and 1 of ($php*)
        and 1 of ($in*)
        and 1 of ($sink*)
        and 1 of ($obf*)
        and not 1 of ($fp*)
}
```

Notes: regexes all have literal atoms (`eval`, `assert`, `system`...) and bounded whitespace. Run over a copy
of your web roots and common CMS/framework releases before deploying; CMS plugins are the main FP source.
Obfuscated one-liner webshells often avoid literal `eval`; pair with file-write telemetry (new `.php` in
upload directories, written by the web server process) from `references/queries.md`.

---

## 3. Family template (fictional "FooLoader", placeholders)

```yara
import "pe"

rule MAL_Win_FooLoader_Config_20261220
{
    meta:
        author       = "BlueTeamSkills"
        date         = "2026-12-20"
        version      = "1.0"
        description  = "TEMPLATE: FooLoader DLL loader - config marker, mutex and RC4 key-schedule code"
        reference    = "CASE-0000"
        hash1        = "<sha256 of sample 1>"
        hash2        = "<sha256 of sample 2>"
        hash3        = "<sha256 of sample 3>"
        scan_context = "file"
        score        = 85
        mitre_attack = "T1027, T1574.002"
        status       = "experimental"

    strings:
        // Strong, attacker-chosen (placeholders)
        $s1 = "FOOCFG::v" ascii                         // config block marker
        $s2 = "Global\\{4b1d-placeholder-mutex}" wide    // mutex
        $s3 = "C:\\dev\\fooloader\\Release\\" ascii      // PDB path fragment

        // Medium: unusual but not unique alone
        $a1 = "/api/v2/check-in" ascii
        $a2 = "Mozilla/5.0 (Windows NT 10.0; FooAgent)" ascii

        // Code: RC4 KSA loop with register/offset wildcards (placeholder bytes)
        $x1 = { 8A 04 ?? 02 D8 8A 0C ?? 02 D9 0F B6 DB 8A 04 ?? 88 04 ?? 88 0C ?? }

    condition:
        uint16(0) == 0x5A4D
        and uint32(uint32(0x3C)) == 0x00004550
        and filesize < 3MB
        and pe.is_dll()
        and (
            1 of ($s*)
            or (1 of ($a*) and $x1)
        )
}

rule MAL_Win_FooLoader_Memory_20261220
{
    meta:
        description  = "TEMPLATE: FooLoader in process memory (headers may be wiped; no filesize/MZ checks)"
        scan_context = "memory"
        score        = 80
        status       = "experimental"
    strings:
        $s1 = "FOOCFG::v" ascii
        $x1 = { 8A 04 ?? 02 D8 8A 0C ?? 02 D9 0F B6 DB 8A 04 ?? 88 04 ?? 88 0C ?? }
    condition:
        all of them
}
```

Notes: the file rule accepts either a strong string or (medium string + code); the memory rule requires
both its signals because process memory is noisier (other modules, heap). Replace every placeholder and
re-run the full test protocol before use.
