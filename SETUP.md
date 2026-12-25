# Simple Banking: Supabase version

1. supabase.com -> New project (free tier is fine). Wait for it to finish setting up.
2. SQL Editor -> New query -> paste all of `schema.sql` -> Run.
3. Project Settings -> API (or the "Connect" button): copy the Project URL and the
   publishable key (older projects call it the "anon" key).
4. Open `index.html`, find these two lines near the top of the <script> and paste your values in:
       const SUPABASE_URL = 'YOUR_SUPABASE_URL';
       const SUPABASE_KEY = 'YOUR_SUPABASE_PUBLISHABLE_KEY';
   Never use the secret / service_role key in this file.
5. Test by opening index.html locally, then redeploy to Netlify
   (the file must be named index.html).
