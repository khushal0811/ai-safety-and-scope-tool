# Setup

How to run Vallum locally and how it is deployed.

## Requirements

- Python 3.11 or newer
- Node.js 18 or newer
- A Supabase project (the free tier is enough)
- An OpenRouter API key

## 1. Database (Supabase)

1. Create a project at supabase.com.
2. In Authentication, enable the Google and GitHub providers and email sign-in. Add your frontend URL (for example `http://localhost:5173`) to the allowed redirect URLs.
3. In the SQL editor, run every file in `supabase/migrations` in order, `001` through `016`. Each file is safe to run once; later files build on earlier ones.
4. From Project Settings, copy the project URL, the anon key and the service role key.

The service role key bypasses row level security. It belongs on the backend only and must never reach the frontend.

## 2. Backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Fill in `backend/.env`:

| Variable | Purpose |
| --- | --- |
| `ENVIRONMENT` | `development` locally, `production` when deployed. Production turns off `/docs` and requires `ATTESTATION_HMAC_KEY`. |
| `CORS_ORIGINS` | Exact frontend origins, comma separated. |
| `OPENROUTER_API_KEY` | Server key used by the judge and the scope parser. |
| `DEFAULT_MODEL` | Judge model. Defaults to `deepseek/deepseek-v4.1-flash`. |
| `SUPABASE_URL` | Project URL. |
| `SUPABASE_SERVICE_ROLE_KEY` | Service role key. |
| `KEY_VAULT_MASTER_KEY` | 64 hex characters. Encrypts saved API keys. Generate with `python -c "import secrets; print(secrets.token_hex(32))"`. |
| `ATTESTATION_HMAC_KEY` | Any long random string. Signs the audit log. Required in production, and changing it later breaks verification of older records (see `ATTESTATION_REANCHOR.md`). |
| `ADMIN_EMAILS` | Optional. Emails that show the admin badge (display only). |
| `BENCHMARK_MAX_RUNS_PER_USER_PER_DAY`, `BENCHMARK_MAX_CONCURRENT_JUDGES` | Benchmark limits. Defaults are 20 and 6. |

Start it:

```bash
uvicorn app.main:app --reload --port 8000
```

## 3. Frontend

```bash
cd frontend
cp .env.example .env
npm install
npm run dev
```

Fill in `frontend/.env`: `VITE_API_URL` (the backend URL), `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY`. `VITE_ADMIN_EMAILS` is optional and display only. Open http://localhost:5173.

## 4. Tests

```bash
cd backend
KEY_VAULT_MASTER_KEY=$(python -c "import secrets; print(secrets.token_hex(32))") pytest
```

The vault tests need a master key, which is why it is set here. CI sets a dummy one.

## 5. Deploy

- **Backend on Render.** `render.yaml` defines the service. Set the secret variables in the Render dashboard: `OPENROUTER_API_KEY`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `KEY_VAULT_MASTER_KEY` and `ATTESTATION_HMAC_KEY`. The app will not start in production without the attestation key.
- **Frontend on Vercel.** Set the three `VITE_` variables. `frontend/vercel.json` sets the security headers and a content security policy; if the backend URL changes, update `connect-src` there.
- **Applying new migrations.** Run any new file from `supabase/migrations` in the Supabase SQL editor before deploying code that depends on it.

## Command-line wrapper

`backend/bin/vallum-cli` (also at `bin/vallum-cli`) checks a command before it runs. See `vallum-cli --help`. Warning-level verdicts block by default; pass `--lenient` to let them through.
