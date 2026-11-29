# RainWise

RainWise serves the existing single-page 3D rainwater tool through a Python API. The API adds server-side accounts, persistent projects and calculation history, profile preferences, maintenance reminders, admin controls, and an optional server-side AI adapter.

## Local development

Python 3.11 or newer is recommended.

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
COOKIE_SECURE=false uvicorn app:app --reload
```

Without `DATABASE_URL`, local development uses `rainwise.db` (ignored by Git). Set `RAINWISE_DB_PATH` to choose another local SQLite file. The deployed service uses PostgreSQL through `DATABASE_URL`.

Open `http://127.0.0.1:8000`. The API health check is at `/api/health`; FastAPI's API documentation is at `/docs`.

## Render configuration

The Blueprint changes the service from static hosting to a Python web service. Before deploying, provision a PostgreSQL database and set its internal connection string as the `DATABASE_URL` secret for the web service. The Blueprint deliberately does not create a paid database automatically.

Set `ADMIN_BOOTSTRAP_TOKEN` to a long, unique secret. Register an account, sign in, then claim the first administrator using that token from the authenticated admin setup flow. Never place the token or AI key in browser code or commit them.

AI features are disabled until `AI_API_KEY` and `AI_MODEL` are configured as server-side environment variables. `AI_CHAT_COMPLETIONS_URL` defaults to the OpenAI-compatible chat-completions endpoint and can be changed for a compatible provider. Uploaded roof images are sent to that provider only when the user explicitly submits the scan; the API does not store them.

After claiming the first administrator, use the Admin section in the account dashboard to update preset-city annual rainfall, estimated installation cost rates, and the educational cards. The configuration is validated and persisted in the database, served to the calculator through `/api/config`, and applies to new calculations; it does not rewrite saved calculation history. Keep rainfall and cost figures evidence-based and clearly treat them as estimates.

Real provider keys, PostgreSQL credentials, external service subscriptions, and deployment costs are not included in this repository. Historical weather estimates and third-party AI output are not a substitute for a site survey, water-quality testing, or engineering advice.
