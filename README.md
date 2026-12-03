# Lorex Camera Tool

A local web app for Dahua-based Lorex IP cameras (LNB8111, LNB9252B and similar) that replaces
the parts of the cameras' own web pages that need the dead browser plugin. All cameras in one
window.

- **Camera strip** on the left with live thumbnails, a motion dot per camera, click to switch.
  Hover (or on a phone, always) shows ✎ to rename and ✕ to remove from the tool; double-clicking a name also renames.
- **Add cameras**: "Scan network" finds every Lorex/Dahua camera on the LAN (no login needed to
  find them), tick the ones you want, enter the shared admin password once, "Add selected".
  Cameras with a different password can be added afterwards on their own. Addresses can also be
  typed in by hand.
- **Live view**: the server keeps one video connection per camera and fans it out to every
  viewer. By default (**Full res**) it decodes each camera's main stream with ffmpeg at full
  resolution, about 6 fps. Click the button to switch a camera to **Fast** (low-res substream,
  less CPU); the choice is remembered per camera. Scroll or pinch to zoom up to 10×, two-finger
  scroll or Space+drag to pan, ⟲ to reset. **Freeze** holds a full-resolution still for precise
  zone work; **Live** resumes video.
- **Add cameras** finds cameras three ways: Dahua's own discovery broadcast, ONVIF discovery, and
  a sweep of the local /24 for hosts with web + RTSP ports, then asks each directly for its model
  and firmware. Older Lorex firmware (2017, 2.400.x) that ignores the broadcast and uses HTTP
  Basic auth is supported.
- **Motion tab** (per camera): the camera's detection regions on its 22 × 18 grid, painted over
  the live picture. Click or drag to paint, Option to erase, Fill/Clear/Invert, per-region name,
  sensitivity and threshold, Enable switch, "Send to camera". On cameras with AI motion
  (LNB9252B) the Smart motion section exposes people/vehicle detection and AI sensitivity.
  A red MOTION flag (and the thumbnail dot) lights whenever that camera reports a motion event.
- **Picture tab** (per camera): brightness, contrast, saturation, hue, gamma, sharpness, noise
  reduction, exposure, backlight/WDR/HLC, day/night, white balance, flip/mirror. Three preview
  modes:
  - **In software** (default): the live picture in the window is filtered locally to approximate
    your change; the camera is untouched until you press **Send**, and **Discard** drops the
    edits. Brightness, contrast, saturation, hue, gamma, sharpness, red/blue gain and flip/mirror
    are simulated (brightness/contrast/gamma scales were calibrated against a real LNB8111; the
    rest are approximations). Settings that can't be simulated are marked "not simulated".
  - **On the camera**: every adjustment is applied to the camera immediately; **Keep** makes it
    permanent, **Revert** restores the previous values.
  - **None**: hold locally, nothing shown, press Send.
  Edited controls are highlighted and the list above the buttons shows each old → new value;
  moving a control back to its original value un-stages it. Unsent edits are remembered per
  camera while you switch between cameras. The cameras keep separate Day/Night/Normal picture profiles and switch between them
  on their own, so "Apply changes to" defaults to **All profiles**; pick a single profile if you
  want different daytime and night-time settings.
- **Smart motion** controls (people/vehicle detection on cameras that have it) are staged the
  same way and go out with the Motion tab's **Send to camera** button.

Everything talks to the cameras through their standard HTTP CGI API with digest authentication.
No plugin, no cloud, nothing installed on the cameras. Python 3 standard library only, plus
ffmpeg (installed via Homebrew) for cameras without an MJPEG substream. Note: for those cameras
the RTSP URL including the camera password appears in the ffmpeg process's arguments, visible to
other users of this Mac via `ps`.

## Run

    cd ~/lorex-camera-tool
    python3 server.py

then open http://localhost:8787/. `start.command` does the same from Finder (double-click).
"Remember on this Mac" stores logins in ~/.config/lorex-camera-tool/cameras.json (mode 600).

To use it from a phone or another computer on your network:

    python3 server.py --lan

and browse to http://<this Mac's IP>:8787/. Anyone on the LAN can then reach the cameras
through it, so leave `--lan` off when you don't need it.

## On a phone

Below 900 px wide (the Home Assistant companion app on a phone) the layout changes: cameras
become a horizontal strip, the video pins below it while the settings scroll underneath, one
finger paints zones, two fingers pinch-zoom and pan, and controls are finger-sized.

## Resource use

Video is decoded only while someone has the page open; decoders stop 90 s after the last request.
While viewing, full-resolution decoding costs roughly 15–25 % of one CPU core and 150–500 MB of
RAM per camera (more for 4K); eight cameras used about 1.6 cores on this Mac. Switch cameras you
rarely look at to **Fast** if that matters.

## Running it somewhere else (Home Assistant add-on)

This folder is also a Home Assistant add-on repository: `lorex_camera_tool/` holds the Dockerfile,
`config.yaml` (ingress, host networking so camera discovery works) and the app files. Run
`./sync.sh` after changing `server.py` or `index.html`, push to the GitHub
repository, add that repository under Settings → Add-ons → Add-on store → ⋮ → Repositories,
install "Lorex Camera Tool" and open it from the sidebar. It is then reachable wherever Home
Assistant is (Nabu Casa remote UI, the companion app, a VPN), behind Home Assistant's login.
Camera logins live in the add-on's /data folder.

## Notes

- Changes are written to the camera immediately and persist in the camera like any change made
  from its own web page.
- "Reload" discards unsent zone edits and re-reads the camera's current config.
- If a setting isn't shown on the Picture tab, that camera didn't report it for that profile.
- `/api/raw?cam=<ip>&path=/cgi-bin/...` proxies any camera CGI call with auth, handy for poking
  at other settings (for example `/cgi-bin/configManager.cgi?action=getConfig&name=Encode`).
