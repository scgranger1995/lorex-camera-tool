# Lorex Camera Tool

Open it from the Home Assistant sidebar ("Lorex Cameras"). Use **Add cameras → Scan network**
to find your Lorex/Dahua cameras and add them with the shared admin password. Logins are kept in
the add-on's /data folder.

Live video is decoded only while someone has the page open and stops 90 s after the last viewer
leaves. Full-resolution decoding costs roughly 15–25 % of a CPU core per camera while viewing;
switch cameras you rarely look at to **Fast** if the Home Assistant machine is small.

Remote access works through whatever you already use for Home Assistant (Nabu Casa remote UI,
VPN, or the companion app): the page is served behind Home Assistant's login via ingress.
