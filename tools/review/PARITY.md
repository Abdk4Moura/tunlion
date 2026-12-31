# Parity with android-mock (the acceptance test)

The baseline is android-mock as served at :5717. Each line must behave the same here, for Android
first, then for other clients through the same views. "[ ]" not checked, "[x]" checked side by side.

## Layout and look
- [ ] Top bar: mark, name, build chip; Build picker; State segment (first five, numbered) and
      "More states"; Light/Dark segment; tool buttons with key caps (H, C, F, M, D, ?).
- [ ] Left stage: Back button, screen title, "id · state · theme · scroll n of m"; the phone with
      status bar (9:41) and nav pill, fitted to the window; hint line below.
- [ ] Right side: tabs "This screen" / "All" with open counts, orphan count, Resolved checkbox.
- [ ] Fonts, colours, spacing, radii and dark palette of app.css, unchanged.

## Using the screen
- [ ] Clicking a control follows what the app does, with a ripple.
- [ ] Motion: page push/pop (fade plus spring slide), sheet rises, dialog scales in, close drops
      away, device row grows into its page, crossfade for in-place/theme/state changes.
- [ ] Back (button, Esc, Backspace) returns along the stack; going to a screen already on the
      stack pops to it.
- [ ] A text field offers the recorded sample values ("typer").
- [ ] Dead taps say why: no visible change, leaves for an Android screen, past the crawl limit,
      failed in capture, not recorded.
- [ ] Scrolling: wheel, Up/Down, j/k, PageUp/Down; the body moves while the bars stay; scroll hint.
- [ ] H shows tappable areas (dead ones differently); hovering one shows where it leads.
- [ ] T and the segment switch theme in place. 1 to 9 and the segment switch phone state, keeping
      the screen and rebuilding the back stack.
- [ ] Instant: the next image is decoded before the motion starts; nothing reloads the page.

## Flow map (M)
- [ ] Every screen of the state as thumbnails in columns "Start", "1 tap in", ...; curves coloured
      by kind; legend; hover lights a screen's links; click opens it; +/- zoom; comment badges;
      current screen marked and scrolled into view; M or Esc closes.

## Focus (F, or /)
- [ ] "Leads here", this screen, "Leads to"; 1 or 2 hops; connecting lines; the tap on each card.
- [ ] Same screen across states counted ("n of m states have it"); state chips filter.
- [ ] Search by title, id and visible text, optionally all states, arrow keys and Enter.
- [ ] "Unreachable from Home" and "Dead ends" lists.

## Compare builds (D)
- [ ] Pick the base; Changed / New / Removed / Same counts; list by state with thumbnails;
      Before, After and Difference panes with percentage; Up/Down; "Open this screen"; theme switch.

## Comments
- [ ] C: click drops a numbered pin snapped to a small control; drag boxes a region; the composer
      names the element; Enter saves, Shift+Enter new line, Esc cancels.
- [ ] Pins follow their element across scroll and builds; other-theme pins look different.
- [ ] Card: text, element chip, state, theme, age, re-attached note; Reply, Resolve/Reopen, Edit,
      Delete; reply edit and delete; inline editors.
- [ ] Hovering a card lights its pin; clicking it goes there and pulses the pin; clicking a pin
      lights its card. Orphans are listed with why and the crop.
- [ ] New comments appear within seconds without a reload.

## Builds and address
- [ ] Newest build by default; "Latest: label · sha · age"; switching keeps state, theme, screen.
- [ ] Address is #state/screen/theme/frame@build and reopens the same view; B focuses the picker.
- [ ] Help card on ? and on the first visit.

## Added on top (in the same visual language)
- [ ] Other clients (desktop, browser, CLI) through the same views.
- [ ] Per-build diff status from the server, approvals and the release gate, missing captures.
- [ ] Authors on comments, the owner marked; read-only notice and sign-in.
