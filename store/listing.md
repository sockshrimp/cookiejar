# Store listing text

## Name
CookieLock

## Short description (≤132 chars)
Encrypts your login cookies so they only work in this browser. Stops stolen cookies from being replayed. Free and open source.

## Category
Privacy & Security

## Full description
Cookie theft is one of the most common ways accounts get hijacked. Malware copies your browser's cookie file and the attacker loads those cookies into their own browser, skipping your password and two-factor login.

CookieLock encrypts your login cookies with a key that only exists in your browser. Websites still see the real cookie, so nothing breaks, but a copied cookie file only contains scrambled values that don't work anywhere else.

• Works on every website, no changes needed from sites
• Only touches HttpOnly login cookies, which page scripts can't read anyway
• Everything happens on your device: no servers, accounts, tracking or ads
• Turn protection off for any site with one click
• Free and open source (MIT): https://github.com/sockshrimp/cookielock

CookieLock makes stolen cookie files far less useful, but it is one layer of defence, not a guarantee. Keep your system and browser updated. Before uninstalling, open the popup and choose "Unlock everything" so you stay logged in.

## Permission justifications (Chrome Web Store form)
- cookies: read new login cookies and replace their stored value with an encrypted copy.
- declarativeNetRequestWithHostAccess: put the decrypted value back into requests to the site that set the cookie.
- host permissions (<all_urls>): login cookies can come from any website, so protection must work on all of them.
- storage: save the on/off setting and the list of excluded sites.
- tabs: show the current site's name in the popup so you can exclude it.
- Remote code: none. All code is in the package.
- Data use: no user data is collected or transmitted.

## Firefox (AMO) data collection
None.
