# YARA Authoring Guide

## String triage

For each candidate string ask, in order:
1. **Is it from a library?** Search it in goodware (`yara -s` with a one-string test rule over the corpus,
   or `grep -rc`). Library strings appear in hundreds of clean files.
2. **Is it attacker-chosen and stable?** Mutex names, config markers, custom protocol headers, typos and PDB
   paths are chosen by the author and survive rebuilds until deliberately changed.
3. **Is it ≥ 4 bytes with a rare 4-byte substring?** YARA picks an *atom* (up to 4 bytes) from each string to
   prefilter with Aho-Corasick. Strings made only of common bytes (`00 00 00 00`, `FF FF`, spaces,
   `http`) produce atoms that hit constantly and slow every scan.
4. **Encoding?** Windows malware often stores UTF-16LE strings: use `wide` (and `ascii` if both).
   Use `nocase` only when case actually varies; it multiplies atoms.
5. **XOR/base64 obfuscated?** `xor` (optionally `xor(0x01-0xff)`) and `base64`/`base64wide` modifiers exist,
   but are expensive on short strings; use only on strings ≥ 8 bytes.

Typical reject list: `This program cannot be run in DOS mode`, `kernel32.dll`, `GetProcAddress`,
`LoadLibraryA`, `Mozilla/5.0` (alone), `.text`, `Rich`, Go `runtime.` symbols, Rust panic strings,
`Microsoft Visual C++ Runtime Library`, OpenSSL error strings, `zlib`/`inflate` copyright strings.

## Hex patterns
- Wildcard bytes that change between builds: registers in ModRM bytes, relative offsets (`E8 ?? ?? ?? ??`),
  immediate addresses.
- Jumps: `[2-6]` bounded. Never unbounded `[-]` near the start; never start a hex string with `??` or a jump.
- Alternatives: `( 6A 40 | 6A 04 )`.
- Make the first 4 non-wildcard bytes rare (good atom).

## Regex
- Must contain a literal of ≥ 4 bytes for a usable atom: `/https?:\/\/[a-z0-9]{8,12}\.top\/gate\.php/`
  (atom from `gate.php` / `.top/`).
- Bound repetitions: `{8,64}` not `+` or `*`. Avoid `.*` and leading wildcards.
- Prefer two plain strings + condition over one complex regex.

## Condition performance
- Cheap checks first: `uint16(0) == 0x5A4D and filesize < 2MB and ...`. Evaluation short-circuits.
- `for` loops over `#s`/`@s[i]` are costly with frequent strings; constrain them.
- Module functions are evaluated after parsing; `pe.*` parsing on every non-PE file is wasted, so put the
  MZ check first.
- `math.entropy(0, filesize)` over large files is expensive; scope to a section:
  `math.entropy(pe.sections[i].raw_data_offset, pe.sections[i].raw_data_size)`.

## Useful modules
| Module | Examples |
|---|---|
| `pe` | `pe.is_dll()`, `pe.exports("ServiceMain")`, `pe.imports("winhttp.dll", "WinHttpOpen")`, `pe.imphash()`, `pe.number_of_sections`, `pe.sections[i].name`, `pe.timestamp`, `pe.number_of_signatures`, `pe.signatures[i].issuer`, `pe.rich_signature` |
| `elf` | `elf.type == elf.ET_EXEC`, `elf.machine == elf.EM_X86_64`, `elf.number_of_sections` |
| `dotnet` | `dotnet.guids[i]`, `dotnet.typelib`, `dotnet.assembly.name`, `dotnet.user_strings` |
| `math` | `math.entropy(off, len)`, `math.mean`, `math.count` |
| `hash` | `hash.sha256(0, filesize)` (slow: only for tiny files, prefer EDR hash search) |
| `time` | `time.now()` (rarely useful) |

`dotnet.guids` (assembly MVID / typelib GUID) is an excellent cluster key for .NET malware built from the
same project.

## Metadata convention

```yara
meta:
    author      = "BlueTeamSkills"
    date        = "2026-12-20"
    modified    = "2026-12-20"
    version     = "1.0"
    description = "Detects FooLoader config block and RC4 key schedule"
    reference   = "https://example.org/report or CASE-1234"
    hash1       = "<sha256>"
    hash2       = "<sha256>"
    scan_context = "file"        // file | memory | both
    score       = 80             // 0-100, expected precision
    tlp         = "TLP:CLEAR"
    mitre_attack = "T1027"
    status      = "test"         // experimental | test | stable
```

Name prefixes: `MAL_` (malware), `HKTL_` (hack tool, dual-use), `WEBSHELL_`, `SUSP_` (suspicious, lower
precision), `APT_`/`CRIME_` only if attribution is solid; `EXPL_` (exploit artifacts).

## YARA-X compatibility notes

YARA-X is a Rust rewrite of YARA by the YARA authors (CLI `yr`). Most YARA 4.x rules work unchanged, but
check these when targeting both engines (and consult the official "differences with YARA" page for the
version you run, since the list evolves):
- **Stricter parsing**: some constructs YARA tolerated are errors in YARA-X (e.g., ambiguous or invalid
  escape sequences in regex and strings, unescaped `{` in regex where it isn't a quantifier).
- **Modules**: `pe`, `elf`, `dotnet`, `macho`, `math`, `hash`, `time`, `console`, `string`, `lnk` and more are
  available; `magic` and `cuckoo` are not. Avoid them in shared rules.
- **Performance model differs**: YARA-X tolerates some patterns that were slow in YARA and warns about others;
  run `yr check` and read warnings rather than assuming YARA 4.x heuristics.
- **Base64/xor modifiers and short strings**: minimum length constraints are enforced more strictly.
- **Tooling**: `yr check` (compile/lint), `yr fmt` (formatter), `yr scan` (`--print-strings`,
  `--threads`), `yr compile`, `yr dump` (inspect module output for a file, e.g., PE metadata as JSON).
- Compile both: `yarac rules.yar /dev/null && yr check rules.yar`.
