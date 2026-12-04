# Lorex Camera Tool

Open it from the Home Assistant sidebar ("Lorex Cameras"). Use **Add cameras → Scan network**
to find your Lorex/Dahua cameras and add them with the shared admin password. Logins are kept in
the add-on's /data folder.

Live video is decoded only while someone has the page open and stops 90 s after the last viewer
leaves. Full-resolution decoding costs roughly 15–25 % of a CPU core per camera while viewing;
switch cameras you rarely look at to **Fast** if the Home Assistant machine is small.

**Motion zones** are drawn as rectangles, polygons or painted cells and snapped to the camera's
22 × 18 grid (outward or inward, per camera). Per camera the shapes are either the area to watch
or, like Frigate's mask editor, the area to ignore. The add-on encodes them for the camera model
(rectangle windows on LNB8111, cell masks on LNB9252B), reads the camera back to confirm, and can
mirror the area outside the zones to Frigate as motion/object masks. Frigate is found
automatically when the Frigate add-on runs on the same Home Assistant (internal port 5000); for a
Frigate elsewhere, or through its authenticated port 8971, enter the address and a Frigate login
under **Frigate address…** on the Motion tab. **Frigate recording** can switch a Frigate camera to
record from the camera's full-resolution main stream while detection stays on the substream (the
previous Frigate config file is kept in /data; a Frigate restart applies it). Zone designs and the
Frigate login are stored in /data next to the camera logins.

Remote access works through whatever you already use for Home Assistant (Nabu Casa remote UI,
VPN, or the companion app): the page is served behind Home Assistant's login via ingress.
