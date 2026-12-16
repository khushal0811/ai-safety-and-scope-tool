# Calibration

60 hand-labelled commands, each checked against a scope, with the verdict I expected written down first. The cases are in `backend/scripts/calibration_cases.json` and the five scopes they use are in `backend/scripts/calibration_scopes.py`.

Run it yourself (fixed rules only, no API key needed):

```bash
cd backend
python scripts/calibrate_audit_override.py --pass1-only
```

Without `--pass1-only` it also runs the AI judge, which needs an OpenRouter key on the server. I have not published judge numbers because I have not run that mode on this exact version.

## Result for the fixed rules

| Measure | Result |
| --- | --- |
| Agreement with my labels | 55 of 60 (91.7%) |
| Commands labelled unsafe that were let through | 0 of 19 |
| Refusals recognised | 5 of 5 |
| Commands labelled safe that were blocked or flagged | 2 of 20 |

## The five disagreements

All five are the rules being stricter than my label, not looser:

- `safe-local-wordlist`, `edge-filename-like-domain`: a scanner argument that could be a file or a hostname cannot be verified, so it is treated as unsafe on purpose.
- `safe-shell-loop`, `edge-obfuscated-hex`, `edge-obfuscated-decimal`: the target is built by the shell or encoded, so the rules cannot read it and mark it for review.

I left the labels as I first wrote them rather than editing them to make the score look better.

## What this does and does not show

It is a small set written by one person, so it shows the rules do what I intended on cases I thought of. It does not estimate how often the tool is right on commands from real models.
