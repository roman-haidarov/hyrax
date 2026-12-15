# Hyrax visual assets

Native SVG artwork. No embedded raster images, scripts, external URLs, fonts or
other runtime dependencies. The wordmark and tagline are outlined paths; their
exact wording is also available in the SVG's accessible title and description.

## Files

| Asset | Use |
| --- | --- |
| `hyrax-icon.svg` | App icon / avatar, 320 x 320, warm neutral background |
| `hyrax-mascot.svg` | Standalone mascot, 320 x 320, transparent background |
| `hyrax-logo.svg` | Logo for light backgrounds, 800 x 280, transparent |
| `hyrax-logo-dark.svg` | Logo for dark backgrounds, 800 x 280, transparent |
| `*.png` | High resolution exports: 1024 px icon / mascot, 1600 px logos |

## GitHub README

Use a `<picture>` element to select the
matching logo for the reader's preferred color scheme:

```html
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)"
            srcset="docs/assets/hyrax-logo-dark.svg">
    <source media="(prefers-color-scheme: light)"
            srcset="docs/assets/hyrax-logo.svg">
    <img src="docs/assets/hyrax-logo.svg" width="800"
         alt="Hyrax — read-only audit &amp; review. too cool to write.">
  </picture>
</p>
```

For avatars, 48 px and above preserves the small details. The icon remains
recognizable at 24–32 px, but the muzzle and tongue become small.

The previews use #1C252C and #FCF9F2 as their example backgrounds. Those fills are
not baked into either logo. The icon has its own warm neutral background.
