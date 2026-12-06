---
name: device-frames
description: Frame screenshots, recordings, webpages, or live UI in dimensionally plausible phone, tablet, laptop, and monitor hardware. 
category: Creative & Media
source: antigravity
tags: [ai, design, image, cro, marketing]
url: https://github.com/sickn33/antigravity-awesome-skills/tree/main/skills/device-frames
---


# Device frames

## When to Use

Use when a screenshot, recording or live UI needs a device frame with an appropriate screen viewport and hardware geometry.

Create the requested image, video, or live component using the project's tools and conventions.
Do not assume a frame library, scripts, server, or browser is available.

## Start with the deliverable

- Determine the device, orientation, content, output format, background, and dimensions. Use
  sensible defaults; ask only when a missing choice materially changes the result.
- Use the supplied screenshot, recording, page, or component. If none is provided, use a blank
  screen or simple original placeholder.
- Build a live component, render an image, or composite a video as requested. Keep the device
  static unless animation is requested.
- Check available tools first. Ask before adding dependencies or changing unrelated project code.

## Construct the frame

Draw the screen and hardware as separate layers with CSS and SVG or equivalent vector tools.

1. Lay out content at the screen's native aspect ratio, then scale the entire device uniformly.
   Never stretch media: use `cover` to crop or `contain` to preserve it. Report cropping.
2. Draw the outer case, bezel, glass, controls, stand, and camera separately from the screen.
   Clip the screen to its display outline. Keep cutouts above screen content and keep the screen
   rectangle distinct from the device's full bounding box.
3. Use continuous rounded corners for modern handhelds. Position buttons, camera, and hinge
   for the selected device and orientation. An open foldable has one continuous inner screen;
   do not insert a gap at the hinge.
4. Give metal, glass, and shadows restrained tonal variation. Keep backgrounds clean and support
   transparency when requested. Do not add manufacturer logos or imply endorsement.
5. Add status bars, home indicators, or other system UI only when requested and not already in
   the source. Synthetic furniture is an approximation, not native system UI.

For landscape, rotate the hardware and screen geometry together while keeping content upright.
Account for iframe restrictions and loading failures when embedding pages.

## Device geometry

Use logical points for layout. Output pixels depend on scale and pixel density, not necessarily
the physical panel resolution.

Use these sizes for the corresponding device; check current official specifications when needed.

| Device                              | Screen in points, width × height | Distinctive details                                                             |
| ----------------------------------- | -------------------------------- | ------------------------------------------------------------------------------- |
| iPhone 17 or 18 Pro                 | 402 × 874                        | Rounded screen, Dynamic Island                                                  |
| iPhone 18 Pro Max                   | 440 × 956                        | Rounded screen, Dynamic Island                                                  |
| iPhone Air                          | 420 × 912                        | Rounded screen, Dynamic Island                                                  |
| iPhone Duo, closed                  | 466 × 678                        | Short, wide outer screen; camera near the upper-right corner; hinge on the left |
| iPhone Duo, fully open              | 951 × 669, inferred              | Wide inner screen; central hinge; under-display camera hidden while inactive    |
| iPad Pro 11-inch                    | 834 × 1210                       | Even bezel; camera in the long bezel                                            |
| iPad Pro 13-inch                    | 1032 × 1376                      | Even bezel; camera in the long bezel                                            |
| Apple Watch Series 12, 46 mm        | 208 × 248                        | Rounded case, side crown, optional strap                                        |
| Apple Watch Series 12, 42 mm        | 187 × 223                        | Rounded case, side crown, optional strap                                        |
| MacBook Pro 14-inch, M6             | 1512 × 982                       | Thin bezel, centred top notch, metal base                                       |
| MacBook Pro 16-inch, PROLED XDR     | 1736 × 1133                      | Thin bezel, rounded display, small camera cutout within the screen              |
| MacBook Neo 13-inch                 | 1204 × 753                       | Rounded top display corners, camera in bezel, no notch                          |
| Studio Display / Studio Display XDR | 2560 × 1440                      | 27-inch 5K panel at 2×; black bezel and aluminium stand                         |

The Duo open-screen value is derived from Apple's 2853 × 2007 App Store screenshot size at 3×.
Apple lists the physical inner panel as 2670 × 1878 pixels; screenshot dimensions do not by
the
