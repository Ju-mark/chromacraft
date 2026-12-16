# Chromacraft (Node.js)

## Deploy on Render
1. Create a PostgreSQL database and copy its connection string. Neon (neon.com) has a free plan.
   Render's own free Postgres expires 30 days after creation.
2. Upload this folder to a GitHub repository (package.json must be at the top level).
3. In Render: New > Web Service > connect the repository.
   - Build command: `npm ci`
   - Start command: `npm start`
4. Add environment variables:
   - `DATABASE_URL` = your connection string
   - `JWT_SECRET` = a long random text
5. Deploy. Tables are created automatically on first start.

## Run locally
    npm install
    DATABASE_URL=postgres://user:pass@localhost:5432/chromacraft JWT_SECRET=dev-secret npm start

## Notes
- Uploaded images are stored in the database, because Render's disk is wiped on restart.
- Render's free web service sleeps after 15 minutes idle; the next visit takes about a minute.
- Data from the old PHP/MySQL site is not copied over.
