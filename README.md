# Browser Lock Standalone

A Chrome extension for casual privacy on a shared laptop. Lock regular web tabs with one click and restore their addresses with a password or a Google Authenticator code. Credentials are verified locally inside Chrome.

## Install

1. Download the repository using **Code → Download ZIP** and extract it.
2. Open `chrome://extensions`, enable **Developer mode**, and click **Load unpacked**.
3. Select the extracted **extension** folder containing `manifest.json`.
4. Open a regular website, set a password of at least 12 characters, and pin Browser Lock. Click its toolbar icon before handing someone your laptop.

## When tabs lock

The extension locks on browser restart, after the last regular window closes, when Chrome reports the workstation locked, and after 60 seconds of system inactivity. Use the toolbar button for an immediate lock. Chrome may receive no event when a monitor is turned off using its own power button.

## How it works

The Manifest V3 service worker switches navigation rules and restores saved tab addresses. Password checks use Web Crypto PBKDF2-SHA256. Optional authenticator codes use TOTP. Credential data stays in the Chrome profile. There is no server to start.

## Scope

Protection applies to ordinary HTTP and HTTPS tabs in the profile where the extension is enabled. Someone with access to the same Windows login can disable the extension. Chrome settings, browsing history, incognito windows, and other profiles remain accessible. Restoring a web address reloads the page, so save unsent forms first.

See [the setup guide](START-HERE.txt) for Authenticator enrollment, installation alongside the older Spring Boot edition, and a quick manual test.
