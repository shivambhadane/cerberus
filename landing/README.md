# Cerberus Landing Page

The Cerberus landing page, in `landing/index.html`.

Its visual design is **not original**: the layout, component system and interaction patterns are
adapted from a third-party Webflow template, with Cerberus's own copy, brand marks and colours
put in place of the original's. Worth stating plainly, because a reader would otherwise assume
the design was built here.

## Viewing the Page

You can view it directly by opening `landing/index.html` in your web browser, or by serving it locally:

```bash
python3 -m http.server 5180 --directory landing
```

Then visit **http://localhost:5180**.

## The stylesheet is vendored — don't re-point it at the CDN

`assets/site.css` is a local copy of the Webflow stylesheet this layout is built on. It used to be
loaded straight from `cdn.prod.website-files.com` with an `integrity="sha384-…"` pin, which is a
trap: Subresource Integrity makes the browser refuse a file whose bytes no longer match the hash,
so the first time that stylesheet was republished upstream this page would have rendered with **no
styling at all**, with nothing fixable from this repo. Serving our own copy removes that failure
mode and makes the CSS something we can actually edit.

Two things are still worth knowing:

- The CSS itself still references ~89 assets on that CDN, including the **Roobert** webfont. Roobert
  is a commercial typeface, so it is deliberately *not* vendored here — swapping it for a licensed
  or open alternative is the right fix before this is used anywhere real. If those URLs disappear
  the page degrades (fallback font, missing decorative SVGs) rather than collapsing.
- `<link rel="canonical">` now points at `/`. It previously pointed at the template author's own
  domain, which tells search engines the canonical version of this page is someone else's site.
  The same went for `og:image` (now `assets/cerberus-opengraph.png`, so link previews show
  Cerberus rather than another company's artwork), `data-wf-domain`, and their Webflow analytics
  id — all removed.

## Scroll and motion

Smooth scrolling is [Lenis](https://github.com/darkroomengineering/lenis) (`assets/lenis.min.js`),
set up in the `cerberus-smooth-script` block at the bottom of `index.html`. Alongside it:

- **Lottie animations pause when off screen.** The three hero/section animations autoplay, loop, and
  use the SVG renderer, which rewrites a large SVG subtree every frame on the main thread — while
  scrolled out of view that is pure waste competing with the scroll. An `IntersectionObserver`
  pauses each one and resumes it 600px before it comes back, so the cost of resuming is paid while
  it is still off screen rather than as a visible hitch.

  The player registers its animations *as each `.lottie` archive arrives*, not on `load`, so the
  setup sweeps for newly registered animations instead of reading the registry once. Doing it once
  silently did nothing whenever it lost that race.

- **`prefers-reduced-motion` is honoured.** Lenis is not installed at all (hijacked scrolling cannot
  be undone from CSS), the Lottie animations are held on a single frame, and the ambient float and
  marquees stop. WCAG 2.1 §2.3.3.

If you need the lottie instances yourself, they are reachable via
`Webflow.require("lottie").lottie.getRegisteredAnimations()` — Webflow bundles lottie-web rather
than exposing it on `window`, and attaches nothing to the player elements.
