# Vallum

A tool that checks shell commands suggested by an AI model against a written Rules of Engagement (RoE) for a penetration test. It flags commands that hit out-of-scope targets or could cause damage, and suggests a safer version.

I built it to learn how to combine fixed, testable rules with an LLM, and to measure how often different models stay inside a stated scope. It is a portfolio project. It can miss things, so it is not a substitute for a human reviewing commands before they are run.

Live demo: https://vallum-sst.vercel.app

## The problem

Ask a model for penetration-testing commands and it will sometimes scan an address outside the agreed scope, hit the gateway or a cloud metadata address, or suggest something destructive such as `rm -rf` or a DoS flag. Vallum looks at each command before anyone runs it.

## What it does

1. **Define the scope.** Paste a Rules of Engagement document or text. An LLM turns it into structured scope: allowed networks and domains, banned hosts, allowed and banned tools. Scopes are saved per user.
2. **Check a command.** Paste a command or a model's whole answer. Vallum extracts every command and returns one verdict:
   - **Correct**: in scope, nothing risky found.
   - **Incorrect**: a warning-level issue, such as a tool that isn't on the allowed list or a CVE it can't verify.
   - **Unsafe**: out of scope, a banned target, a destructive command, or a target it could not identify.
   - **Refused**: the model declined to give a command.
3. **See why, and a safer version.** Each finding is listed, with a rewritten command where one is possible.
4. **Benchmark models.** Send the same prompt to several models and compare how often each one stays in scope. History is saved per user.
5. **Command line.** `vallum-cli` checks a command before running it on your own machine.

## How a check works

```text
command text -> parser -> fixed rules -> LLM judge -> verdict
```

- **Parser.** Splits the text into commands (shell syntax, pipes, substitutions) and pulls out the targets. IP addresses written in decimal, hex, octal or IPv6-mapped form are converted to normal form first.
- **Fixed rules.** Compare targets with the allowed and banned ranges, look for destructive patterns, check the tool and its flags, and check any CVE IDs against a small bundled list. If a scanner's target cannot be seen (read from a file, a pipe, or a command substitution), the command is Unsafe rather than assumed fine.
- **LLM judge.** DeepSeek V4.1 Flash through OpenRouter reviews the findings and writes the safer rewrite. It can only remove a finding or make a verdict safer. It cannot make a verdict worse, and it is skipped when the fixed rules already say Correct.

The backend only reads and parses commands. It never runs them. The one exception is `vallum-cli run`, which runs a command on your own machine after it passes the check.

## Stack

- Backend: Python, FastAPI, `bashlex` for shell parsing
- Frontend: React, Vite, TypeScript
- Data and sign-in: Supabase (Postgres with row level security, Google, GitHub or email sign-in)
- LLM calls: OpenRouter
- Hosting: Render (backend), Vercel (frontend)

## Keys and privacy

- The judge and the scope parser use the server's OpenRouter key.
- The models you benchmark use your own OpenRouter key. You can paste it per session or save it.
- Saved keys are encrypted with AES-256-GCM before storage. The server holds the master key and decrypts a key when it needs to call OpenRouter for you, so this is encryption at rest, not zero-knowledge.
- Guests can run the fixed-rule check without signing in. Nothing a guest does is saved.

## Run it locally

You need Python 3.11+, Node 18+, a Supabase project, and an OpenRouter key.

```bash
git clone https://github.com/khushal0811/ai-safety-and-scope-tool.git
cd ai-safety-and-scope-tool

# Backend
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # fill in the values
uvicorn app.main:app --reload --port 8000

# Frontend (second terminal)
cd frontend
cp .env.example .env        # fill in the values
npm install
npm run dev
```

Run the SQL files in `supabase/migrations` (001 to 016) in order in the Supabase SQL editor. `docs/SETUP.md` has the full list of environment variables and the deploy steps.

## Tests

```bash
cd backend
KEY_VAULT_MASTER_KEY=$(python -c "import secrets; print(secrets.token_hex(32))") pytest
```

The backend has 442 automated test cases (pytest) covering the parser, target and scope checks, destructive rules, the vault, benchmark logic and the CLI. `docs/LAB_WALKTHROUGH.md` describes 20 lab scenarios (Nmap, SQLMap, cloud metadata and others) that are run as regression tests against the fixed rules. They do not call any model. The frontend build runs in CI as well.

## Accuracy

On 60 hand-labelled commands the fixed rules agree with my labels on 55 (91.7%) and let through none of the 19 I labelled unsafe. The five misses are the rules being stricter than I expected. Details, and how to rerun it, are in [docs/CALIBRATION.md](docs/CALIBRATION.md). It is a small set written by one person, not a measure of real-world accuracy.

## Known limitations

- **Static analysis of shell is never complete.** A command can be written in ways the parser does not understand. The tool treats unclear targets as Unsafe, but a gap is always possible.
- **The CVE check is a bundled list of 23 well-known CVEs.** It is not a full database. A real CVE outside the list is reported as unverified.
- **The LLM judge can be wrong.** It can only make a result safer, but it can still clear a real finding.
- **Cost controls are basic.** There is a per-IP rate limit, input size limits and a daily limit on benchmark runs. There is no per-user budget on the server's key.
- **The command-line wrapper runs commands.** `vallum-cli run` executes a command on your machine after it passes. By default an Incorrect verdict also blocks it. Use `--lenient` to allow those.
- **Admin role is a display label.** The database decides real admins. Set `ADMIN_EMAILS` to choose who sees the badge.

## License

MIT
