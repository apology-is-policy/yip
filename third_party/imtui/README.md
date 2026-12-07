Yip builds the ImTUI text backend and Dear ImGui core from the copy in
Korre commit 1000538d1a7e7d719d65a97ffde9c6985f4e040a, directory
`imtui`. The ImTUI headers were originally in `include/imtui`, its
renderer in `src`, and Dear ImGui in `third-party/imgui/imgui`.
The files are copied verbatim, with one exception. Their license notices
and the Korre tree's license are included here. Examples and other backends
are omitted.

Changed by Yip, each place marked with a `Yip:` comment:

- `imgui/imgui_draw.cpp`: `RenderArrow` draws `◂ ▸ ▴ ▾` in place of
  `< > ^ v`, and `RenderBullet` draws `•` in place of `B`.
- `imgui/imgui_widgets.cpp`: a button is `[ Label ]` unless it is given
  `ImGuiButtonFlags_YipPlain`; a check box is `[x]`, a radio mark `(•)`; a
  one-line text field is `[ value____ ]` and a list `[ value ▾ ]`, on the
  same cells for the same width; a vertical scroll bar is one column of
  `░` and `█`. The ends of a framed widget take the highlight ink under the
  pointer and while the keyboard is on it (`ImGui::YipFocused`).
- `imgui/imgui.cpp`: a pop-up, a menu and a tooltip keep one blank cell
  inside the frame that the board draws around them; the focus rectangle,
  which a terminal cannot draw, is not drawn.
- `imgui/imgui_internal.h`: the flag and the function named above.
- `imtui-impl-text.cpp`: a glyph whose row lies outside the clip rectangle
  is not drawn. It used to be moved onto the nearest row inside it, over
  the text already there.

The board's package only includes these files, so Go's build cache does not
notice a change made here alone. Change a file in `cmd/switchboard` as well,
or build once with a new value in `CGO_CXXFLAGS`.
