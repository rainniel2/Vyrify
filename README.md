# Vyrify

Vyrify checks suspicious messages, links, screenshots, and files for common
scam warning signs. It's a static, client-side app — everything (pattern
matching, OCR, QR reading, PDF text extraction) runs in the browser. Nothing
you paste or upload is sent to a server.

It's also an installable PWA: after the first visit, it keeps working
offline, including the checker itself.

## Project structure

Plain HTML/CSS/JS — no build step required.

```
index.html
style.css
script.js              checker logic (detection rules, scoring, rendering)
reveal.js              small scroll-reveal effect
pwa.js                 service worker registration + install button
service-worker.js       offline caching
manifest.webmanifest    installability metadata
favicon.svg / icons/    app icons
```

`package.json` and `src/` are leftover Tailwind tooling from the original
project. Tailwind is only used to generate `src/output.css`, which contains
a plain CSS reset — the actual design lives in `style.css`. You do **not**
need Node or a build step to run or deploy this site.

## Run it locally

Because the service worker requires `http://` (not `file://`), serve the
folder instead of opening `index.html` directly. Any static server works,
for example:

```bash
npx serve .
```

Then open the printed `http://localhost` URL.

## Deploy: GitHub + Vercel (free)

1. **Create a GitHub repo** and push this folder to it:

   ```bash
   git init
   git add .
   git commit -m "Vyrify"
   git branch -M main
   git remote add origin https://github.com/<your-username>/<your-repo>.git
   git push -u origin main
   ```

2. **Import it into Vercel**
   - Go to [vercel.com](https://vercel.com) → **Add New… → Project**
   - Select your GitHub repo
   - Framework Preset: **Other**
   - Build Command: leave empty
   - Output Directory: leave as `.` (root)
   - Click **Deploy**

   Vercel serves this as a static site with HTTPS by default, which is
   required for the service worker and installability to work at all.

3. **Verify the PWA is working** once deployed:
   - Open the deployed URL in Chrome
   - DevTools → Application → Manifest: should show no errors and list all
     4 icons
   - DevTools → Application → Service Workers: should show the worker as
     "activated and running"
   - You should see an install icon in the address bar (desktop) or an
     "Install app" button in the site header (all platforms)
   - Try loading the page again with your network disabled — it should
     still load

## Updating the app

Whenever you change `style.css`, `script.js`, or other cached files, bump
`CACHE_VERSION` at the top of `service-worker.js` (e.g. `v1` → `v2`). This
forces browsers to fetch the new files instead of serving stale cached
ones. Without this, people who installed the app may keep seeing the old
version until the cache naturally expires.

## Notes on offline support

The first time someone uses each input type (link, file, SMS, etc.) while
online, the service worker caches the libraries it needs — Google Fonts,
jsQR, Tesseract.js, and pdf.js — so later checks of the same type keep
working offline. A brand-new install with zero connectivity ever won't
have those libraries yet; the app shell and the SMS/Email pattern checker
(which don't need those libraries) work offline immediately.
