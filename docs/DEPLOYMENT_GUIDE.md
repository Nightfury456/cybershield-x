# Deployment & GitHub Guide — CyberShield X

## 1. Local Development
- Copy `.env.example` to `.env` (never commit `.env`).
- Run backend migrations and seed:
  ```powershell
  cd backend
  .\.venv\Scripts\alembic.exe upgrade head
  .\.venv\Scripts\python.exe -m app.database.seed
  .\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
  ```
- Run frontend:
  ```powershell
  cd frontend
  npm run dev
  ```

## 2. Zero-Cost Public Website Deployment ($0 Stack)
1. **GitHub:** Push this repository (`git remote add origin <url> && git push -u origin main`).
2. **Database (Free PostgreSQL):** Create a free project on **Neon** or **Supabase** and copy its `postgresql+psycopg://...` connection string.
3. **Backend (Free Container Host):** Deploy `backend/Dockerfile` to **Hugging Face Spaces (Docker SDK)** or **Render** with env vars:
   - `DATABASE_URL=<neon_postgres_url>`
   - `JWT_SECRET_KEY=<strong-random-secret>`
   - `CORS_ORIGINS=https://<your-vercel-domain>.vercel.app`
4. **Frontend (Free Static/SPA Host):** Connect `frontend/` to **Vercel** (uses `frontend/vercel.json`) with env var:
   - `VITE_API_BASE_URL=https://<your-backend-url>`
