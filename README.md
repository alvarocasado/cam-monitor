# Ragu cam

A web page that turns a laptop, tablet or phone into a live camera, and lets you watch it from another browser. Nothing to install.

## Use it

1. On the device that stays home, open the page and choose **Use this device as the camera**. Allow the camera and microphone.
2. Scan the QR code with the phone you take with you, and bookmark the page it opens.
3. Leave the camera device plugged in, unlocked, with the page in front.

While watching you can listen, talk, take a photo, switch the camera and see a list of recent movement and sounds.

## Publish it on GitHub Pages

Put these files at the top of a repository, then choose **Settings > Pages > Deploy from a branch > main / (root)**. There is no build step. The page must be served over https, which GitHub Pages does.

## How it connects

- Video goes straight between the two browsers over WebRTC, encrypted. It isn't recorded or uploaded.
- The public [PeerJS](https://peerjs.com) server only introduces the browsers to each other. It is free and comes with no uptime promise.
- The watch link holds a secret key, after the `#`, which browsers don't send to any server. Both ends prove they know it before any video flows. Anyone with the link can watch; **Settings > Make a new link** on the camera locks old links out.
- Some networks block direct connections, mobile ones above all. The video then needs a relay (TURN) server. The page tries the PeerJS one; for something more dependable, enter your own under **Settings > Relay server** on the camera. Saving tests it first. The watch link then carries the relay details, and phones with an older link get them from the camera, encrypted with the key in the link. A VPN into the camera's home network also works, with no relay.

## Security

- **The watch link is the key.** Whoever has it can watch, listen, talk and change the camera's settings. The camera page hides it once a phone has connected.
- **You can add a password.** Set it under **Settings > Password** on the camera. A leaked link is then not enough to watch. Each phone asks for it once, and again when it changes or after the time you choose (30 days to start with). Setting or changing it disconnects everyone. It can only be changed on the camera.
- **How the password is checked.** The camera checks it after the key, one try at a time, and each wrong try makes the next wait longer, up to 30 seconds. Wrong tries show in the activity list. Phones keep a random pass that the camera can cancel, not the password. Someone with the link could pose as the camera while the real one is off and collect a proof to test guesses against, so choose a password that is hard to guess.
- **You can see who joins.** The activity list shows when a phone or browser connects for the first time, and the watch page says when more than one is watching. If you don't recognise one, use **Settings > Make a new link** on the camera, and change the relay password.
- **The introduction server isn't trusted.** It sees IP addresses and when you connect, but not the key, the relay password or the video. It could block a connection, not join one.
- **Pages on the same address share storage.** Every GitHub Pages site under one account's `github.io` address can read what the others save in the browser, including this key, and shares the camera permission. Only publish pages you trust there, or give this one its own address.
- **Whoever can push to this repository controls the page.** Protect the GitHub account with two-factor sign-in.

## Limits

- Browsers stop the camera when the phone locks or another app comes to the front.
- The activity list lives in the camera page's memory (last 60 items) and clears when that page reloads.
- There are no push notifications while the watch page is closed.

## Change it

When you change `app.js` or `style.css`, raise the number in `version.txt` and in the two `?N` addresses in `index.html`. Pages with an older version then reload themselves when opened.

## Test locally

`npx http-server` and open `http://localhost:8080`. Cameras work on `localhost` without https, but not on other devices over plain http.

`vendor/` holds PeerJS 1.5.5 and qrcode-generator 2.0.4, both under the MIT license.
