# wa-outbox-worker

Generic GitHub Actions worker that drains pending document rows from an encrypted outbox table and forwards them over WhatsApp.

All credentials and session encryption keys are stored strictly in GitHub Actions Secrets (`SUPABASE_URL`, `SUPABASE_API_KEY`, `SUPABASE_EXT_TOKEN`, `WA_SESSION_ENC_KEY`, `TELEGRAM_BOT_TOKEN`, `WA_NOTIFY_NUMBER`, `OWNER_TELEGRAM_CHAT_ID`). Zero secrets live in this repository.
