# Vyrify

Vyrify checks suspicious messages, links, screenshots, and files for common
scam warning signs.

## Notes on offline support

The first time someone uses each input type (link, file, SMS, etc.) while
online, the service worker caches the libraries it needs — Google Fonts,
jsQR, Tesseract.js, and pdf.js — so later checks of the same type keep
working offline. A brand-new install with zero connectivity ever won't
have those libraries yet; the app shell and the SMS/Email pattern checker
(which don't need those libraries) work offline immediately.
