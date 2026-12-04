## 1.2.2
- A camera whose Frigate inputs carry no record role is shown as recording from its detect stream (Frigate's default) instead of "nothing", so the restart hint no longer shows for untouched cameras.

## 1.2.1
- Reads Frigate's config file correctly (Frigate returns it as a JSON string). The detect-size option is off by default.

## 1.2.0
- **Frigate recording** per camera: record from the camera's full-resolution main stream while Frigate keeps detecting on the light substream (a `<camera>_record` go2rtc stream plus a record-only input, written through Frigate's config API with the previous file kept in /data), optionally pinning the detect size to the substream's own resolution. Shows what each Frigate role uses and what the camera encodes; **Restart Frigate** applies it.

## 1.1.3
- **Shapes mark** per camera: *Areas to watch* (the shapes are the zone, as before) or *Areas to ignore* (the shapes are what to leave out, like Frigate's own mask editor: the camera is armed everywhere else and Frigate gets the shapes themselves, exactly as drawn, instead of a grid-snapped complement). Pick *Areas to ignore* when you have drawn the sky, the road or a neighbour's yard.

## 1.1.2
- Frigate applies a mask update a moment after answering; the tool now waits for the masks to show up before reporting instead of flagging them as not applied.

## 1.1.1
- Finds the Frigate add-on from the host network: asks the Supervisor's DNS for the Frigate container address (the host resolver does not know add-on names). Accepts Frigate's plain-text version answer.

## 1.1.0
- Motion zones redone as a shape editor: rectangles with resize handles, polygons with draggable corners, painted cells, undo/redo, up to four zones per camera, "Copy to…" other cameras.
- Fixes zones not applying: the 2017/2018 LNB8111 firmware ignores cell masks and needs rectangle windows (now written, with the exact rectangles shown dashed), the LNB9252B needs its cell masks mirrored (bit 21 = leftmost column); requests are split under the older firmware's ~1000-character limit. After sending, the camera is read back and the result verified.
- Snap to grid per camera: outward (arm every touched cell) or inward (only cells fully inside).
- Frigate sync: the area outside the zones is written as Frigate motion masks (and optionally object masks) named outside_zone, outside_zone_2… through Frigate's config API; other masks are kept. Frigate is found automatically next to this add-on, or set under "Frigate address…".
- `--demo` flag starts the tool with two pretend cameras for trying it without hardware.

## 1.0.4
- Cameras open on a frozen full-resolution frame; Live switches to video. Full-res stills come from the decoder or an ffmpeg grab (LNB9252B snapshot.cgi is only 704x480). Fixes an occasional black frame. Quieter motion-event reconnects on 2017 firmware.

## 1.0.3
- Rename button on each camera (works on phones); in-page dialogs instead of browser prompt boxes, which the Home Assistant apps do not show reliably.

## 1.0.2
- Phone layout for the Home Assistant companion app: horizontal camera strip, pinned video, touch painting, pinch-zoom and two-finger pan, larger controls.

## 1.0.1
- Network sweep during camera discovery now also works on Linux (Home Assistant add-on).

## 1.0.0
- First release: multi-camera live view, motion zones, picture settings with software preview.
