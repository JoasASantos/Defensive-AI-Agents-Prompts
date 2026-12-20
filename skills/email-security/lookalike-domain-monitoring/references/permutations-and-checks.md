# Permutations and passive checks

## Permutation families (example base: `corpbank.com`)
| Family | Example |
|---|---|
| Omission | `corpbnk.com` |
| Repetition | `corpbaank.com` |
| Transposition | `copbrank.com` |
| Replacement (keyboard-adjacent) | `corpbanj.com` |
| Insertion | `corpbanko.com` |
| Homoglyph ASCII | `c0rpbank.com`, `corpbank.corn` (`m` → `rn`), `corpbank.c0m` |
| Homoglyph IDN | `соrpbank.com` with Cyrillic `с`/`о` → shown as `xn--...` |
| Bitsquat | `cospbank.com` (`r` 0x72 → `s` 0x73, one bit flip) |
| Hyphenation | `corp-bank.com` |
| Vowel swap | `corpbenk.com` |
| TLD swap | `corpbank.co`, `.cm`, `.net`, `.org`, `.io`, ccTLD of operating countries |
| Subdomain flattening | `wwwcorpbank.com`, `mailcorpbank.com` |
| Combosquat | `corpbank-login.com`, `secure-corpbank.com`, `corpbank-support.net`, `corpbankhr.com` |
| Dictionary / brand+product | `corpbank-payroll.com` |

Homoglyph quick table: `o`↔`0`/`о`(Cyrillic), `a`↔`а`, `e`↔`е`, `i`↔`l`↔`1`↔`ı`, `m`↔`rn`, `w`↔`vv`, `d`↔`cl`, `g`↔`q`.

## dnstwist (open-source) usage
```bash
dnstwist --registered --format csv --mxcheck --whois corpbank.com > twist.csv   # performs DNS + WHOIS lookups (passive to target)
dnstwist --dictionary keywords.txt --tld tlds.txt --registered corpbank.com
```
`--lsh`/`--phash` fetch the web page for similarity: this **contacts the suspect host**. Run only from an isolated
analysis environment approved for that purpose, never from a corporate endpoint.

## Passive checks per domain
```bash
dig +short A d.example; dig +short MX d.example; dig +short NS d.example
dig +short TXT d.example | grep spf; dig +short TXT _dmarc.d.example
curl -s "https://rdap.org/domain/d.example" | jq '.events'        # registration/expiration events
curl -s "https://crt.sh/?q=%25.d.example&output=json" | jq '.[].not_before' | sort -u
```
DNS lookups to the domain's authoritative servers are visible to the registrant (low-signal, accepted).
Screenshots and content: use a URL-scan / sandbox service (`ti.lookup`, `sandbox.submit` with private visibility).

## Re-check cadence
| Class | Re-check |
|---|---|
| armed | daily until takedown or 30 days quiet |
| staged | weekly |
| watch | weekly for 90 days, then monthly |
State changes (new MX, new cert, content appears) trigger immediate re-scoring.
