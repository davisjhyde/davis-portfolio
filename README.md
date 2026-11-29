# Davis Videography

Cloudflare Worker + R2. Clips live in the `davis-clips` bucket; the list of clips (`state.json`) lives there too.

Setup in the Cloudflare dashboard, once:
1. Workers & Pages > Create application > Import a repository > pick this repo. Keep the Worker name `davis-portfolio`.
2. Worker > Settings > Variables and Secrets > add a **Secret** named `EDITOR_PASSWORD` with the password you want.
3. Push a commit (or Retry deployment). The domain davishyde.com is attached by `wrangler.jsonc`.

Editing: open the site, click the lock icon in the footer, enter the password.
