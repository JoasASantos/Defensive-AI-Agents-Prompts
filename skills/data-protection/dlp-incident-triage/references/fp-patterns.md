# DLP match validation and false-positive patterns

Use in SKILL.md step 2. Validate on the **unique** matches. Never print full values while doing so: the
agent may compute on values inside its working context but outputs only counts and masked forms.

## 1. Checksum validation

### Payment card numbers (PAN)
- Length 13–19 digits after removing spaces/dashes. Common IIN prefixes: Visa `4`; Mastercard `51–55`,
  `2221–2720`; Amex `34`, `37` (15 digits); Discover `6011`, `65`, `644–649`; JCB `3528–3589`; Elo/Hipercard
  have Brazil-specific ranges (check your acquirer's list).
- **Luhn:** from the rightmost digit, double every second digit; subtract 9 from results > 9; sum all digits;
  valid if `sum % 10 == 0`. About 10% of random digit strings pass Luhn, so Luhn alone is weak: require IIN +
  length + keyword proximity ("card", "cartão", "visa", "exp", "validade", "CVV") or ≥ N validated PANs.
- Well-known test numbers (always FP for real-leak purposes, but may indicate a developer sending test
  fixtures): `4111 1111 1111 1111`, `4242 4242 4242 4242`, `5555 5555 5555 4444`, `3782 822463 10005`,
  `6011 1111 1111 1117`, and other numbers published in payment-provider test docs.

### CPF (Brazil, 11 digits)
1. Reject if all digits are equal (`000.000.000-00` … `999.999.999-99`): these pass the math but are invalid.
2. First check digit: multiply digits 1–9 by weights 10…2, sum, `r = (sum * 10) % 11`; if `r == 10` then `r = 0`.
   Must equal digit 10.
3. Second check digit: multiply digits 1–10 by weights 11…2, same formula. Must equal digit 11.
- Random 11-digit strings pass with probability ~1%. Common noise: phone numbers with area code (11 digits
  starting with DDD and `9`), order numbers, protocol numbers.
- Keywords: `CPF`, `cadastro de pessoa física`, `contribuinte`.

### CNPJ (Brazil, 14 characters)
- Weights first DV: `5,4,3,2,9,8,7,6,5,4,3,2` over positions 1–12; second DV: `6,5,4,3,2,9,8,7,6,5,4,3,2` over
  positions 1–13. `r = sum % 11`; DV = `0` if `r < 2`, else `11 - r`.
- Alphanumeric CNPJ: Brazil's Receita Federal introduced CNPJs whose first 12 characters may contain letters
  (rollout from July 2026). For letters, the value used in the sum is the character's ASCII code minus 48;
  check digits remain numeric. Regex-only detectors written for `\d{14}` will miss new CNPJs; validators that
  assume digits will mis-score them.
- CNPJ is a company identifier; on its own it is usually not personal data. Treat as low sensitivity unless the
  policy says otherwise (sole proprietors can be an exception).

### US SSN
- Format `AAA-GG-SSSS`. Invalid: area `000`, `666`, `900–999`; group `00`; serial `0000`. Known publicized
  number `078-05-1120` is always FP. Without dashes, 9-digit strings are extremely noisy: require keyword
  proximity (`SSN`, `social security`).

### IBAN
- Move the first 4 characters to the end, replace letters with numbers (A=10 … Z=35), compute the integer
  mod 97: valid if result is `1`. Check country length (e.g. BR 29, DE 22, GB 22, FR 27).

### Other identifiers
- Brazilian RG: format varies by state; no universal checksum: rely on keywords and context.
- Email addresses and phone numbers alone: low signal; count only with other PII in the same record.
- Secrets: AWS access key IDs `AKIA`/`ASIA` + 16 uppercase alphanumerics; private key headers
  (`-----BEGIN … PRIVATE KEY-----`); JWTs (`eyJ…` three dot-separated base64url parts). Secret matches are
  **never** closed as FP on pattern alone: confirm whether the secret is live with its owner.

## 2. Test and sample data indicators
- Paths or names: `test`, `tests`, `fixtures`, `mock`, `sample`, `dummy`, `seed`, `faker`, `synthetic`, `example`.
- Content: sequential or repeated values, names like "John Doe"/"Fulano de Tal", domains `example.com`/`.test`.
- Sender is QA/engineering and recipient is a test system or vendor sandbox domain.
- Synthetic generators produce **valid** checksums: test data can pass Luhn/CPF. Look at path, sender and
  context, not only math.

## 3. Structural noise (regex hits on non-sensitive numbers)
| Pattern | Typical trigger |
|---|---|
| Log files, CSV exports with numeric IDs | 16-digit transaction IDs pass PAN regex |
| Timestamps / epoch millis | 13-digit epoch values (`17xxxxxxxxxxx`) look like card numbers |
| Tracking/shipping numbers, invoice numbers, boletos (Brazil `linha digitável`) | CPF/CNPJ/PAN regex |
| Phone numbers (BR 11 digits) | CPF regex |
| Excel/financial models with large numbers | PAN regex in cells |
| Base64 blobs, images embedded in docs, compiled binaries | Random digit runs |
| Email signatures, disclaimers | Keyword-only rules ("confidential") firing on every mail |

## 4. Verdict hints from validation
| Signal | Interpretation |
|---|---|
| `valid_ratio ≥ 0.8` and keyword proximity | Real data |
| `valid_ratio 0.2–0.8` | Mixed: often real data plus noise; check a few masked examples with the owner |
| `valid_ratio < 0.2` and no keywords | Likely FP; tuning candidate |
| EDM / fingerprint / sensitivity-label match | Real by design; FP only if the label was misapplied |
| Classifier (ML) match only | Medium confidence; confirm with document type and owner |

## 5. Tuning patterns to propose (implementation via `detection-tuning`, tier C)
- Add checksum validation and IIN/length checks to custom regex detectors.
- Require keyword proximity (≈ 50–300 characters, per engine).
- Raise minimum unique validated matches per channel (e.g. external email ≥ 5 PANs, USB ≥ 10 records).
- Replace broad regex with exact data match (EDM) for customer master data.
- Exclude test repositories and QA mailboxes by path/sender, with an expiry and owner.
- Differentiate enterprise vs consumer GenAI destinations (tenant restrictions, app instance IDs) instead of
  blocking or allowing a whole domain.
- Distinguish user's own data (self-addressed with identifiers matching the user) where policy allows.
