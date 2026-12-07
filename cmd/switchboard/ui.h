// Shared by the board's translation units: inks, the live snapshot, the
// Korre pane frame and the room the operator is in.
#ifndef YIP_SWITCHBOARD_UI_H
#define YIP_SWITCHBOARD_UI_H

#include <string>
#include <vector>

#include "imtui/imtui.h"
#include "imgui/imgui_internal.h"

#include "bridge.h"

namespace sb {

// ImTUI keeps one colour-cube index for each cell. board_init maps the
// indices of these inks back to their exact values at the tcell boundary, so
// each ink here must fall on a cube cell of its own.
extern const ImColor fore_blue, fore_red, fore_yellow, fore_green;
extern const ImColor fore_muted, fore_violet, fore_bright;
// Backgrounds are cube cells too. These three are keys: board_init gives each
// one the colour it stands for.
extern const ImColor back_bar, back_select, back_hover;

struct LiveCall {
    std::string id, subject, status, floor, participants, route, progress;
};
extern std::vector<LiveCall> live_calls;
extern int selected_call;
extern std::string live_line, live_error;
extern bool live, reset_layout;
extern std::vector<std::string> known_lines, pbx_lines, known_extensions;

struct PaneLayout {
    ImVec2 position, size;
};
void place_pane(PaneLayout &previous, ImVec2 position, ImVec2 size, bool toggle, const char *name);
void pane_frame(const char *title, bool expanded, bool closable = false);
bool begin_pane(const char *name, ImGuiWindowFlags flags = 0, bool *open = nullptr);
void clip_pane_content();
void divider();
void status_lines(const std::string &text, const std::string &inks, bool wrap = false);
bool pbx_label(const std::string &line);
void switch_line(const std::string &line);

// False under YIP_REDUCED_MOTION. Every moving mark has a still form.
bool motion();

// A pane that belongs to a room: it fills the place the room gives it and
// cannot be dragged away. The frame is the same Korre frame.
bool begin_room_pane(const char *name, const char *title, ImVec2 position, ImVec2 size, ImGuiWindowFlags flags = 0);
void end_room_pane();

// The scrolling inside of a pane. Its first text cell is the one given. The
// vendored ImGui starts each window one column to the left of its origin and
// culls a glyph there, so the body begins a column early and indents by one.
bool begin_body(const char *id, ImVec2 first_cell, ImVec2 size);
void end_body();

// Text cut to a number of cells, with an ellipsis when something was cut.
std::string fit(const std::string &text, int cells);
int cells(const std::string &text);
// "16 s", "3 min", "2 h", "5 d".
std::string span_text(long long seconds);

// Rooms. A tab appears once its room exists.
enum Room { RoomBoard, RoomExchange, RoomRoadmaps, RoomTeam, RoomFrames, RoomCount };
extern Room room;
bool room_built(Room r);
void enter_room(Room r);

// Chrome around the room.
void header_status(int width);
void room_tabs(int width);
void bottom_rows(int width, int height);
// How many rows the chrome takes under the room: the key bar, and the hint
// line above it when the terminal is tall enough.
int rows_below(int height);
// The line above the key bar explains the thing under the pointer. A widget
// calls hint() while it is hovered; the room's own line shows otherwise.
void hint(const char *text);

// Roadmaps: the dock on the Board and the room.
extern bool dock_open;
void toggle_dock();
int dock_height(int available);
void draw_dock(ImVec2 position, ImVec2 size);
void draw_roadmaps_room(int width, int top, int height);
void open_roadmap(const std::string &agent);
bool has_roadmap(const std::string &agent);
bool roadmaps_wanted();
// Text for the operator's clipboard, taken by the Go side.
void copy_text(const std::string &text);

} // namespace sb

#endif
