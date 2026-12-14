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
// A key, like the backgrounds below: the ink of a track, an empty field cell.
extern const ImColor fore_faint;
// Backgrounds are cube cells too. These are keys: board_init gives each one
// the colour it stands for.
extern const ImColor back_bar, back_select, back_hover;
extern const ImColor back_field, back_field_hover, back_popup;

struct LiveCall {
    std::string id, subject, status, floor, participants, route, progress;
    // The Unix time of its newest entry and its number of turns; zero where
    // the Line's source does not say.
    long long last;
    int turns;
};
extern std::vector<LiveCall> live_calls;
extern int selected_call;
extern std::string live_line, live_error;
// The header's lamps: "on", "warn", "off" or empty, and what the Trunk says.
extern std::string pbx_lamp, trunk_lamp, trunk_text;
extern bool live, reset_layout;
extern std::vector<std::string> known_lines, pbx_lines, known_extensions;

struct PaneLayout {
    ImVec2 position, size;
};
void place_pane(PaneLayout &previous, ImVec2 position, ImVec2 size, bool toggle, const char *name);
void pane_frame(const char *title, bool expanded, bool closable = false, bool foldable = true);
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

// Rooms. A tab appears once its room exists. The Pair room exists on the Line
// of a pair only, so it comes last: no other room changes its place or key.
enum Room { RoomBoard, RoomExchange, RoomRoadmaps, RoomTeam, RoomFrames, RoomPair, RoomCount };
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
// What the keys selected in the room. The line says it while nothing is
// under the pointer and nothing was just announced, and F1 leads to its
// word as it does for the thing under the pointer.
void hint_selected(const char *text);

// Roadmaps: the dock on the Board and the room.
extern bool dock_open;
void toggle_dock();
int dock_height(int available);
void draw_dock(ImVec2 position, ImVec2 size);
void draw_roadmaps_room(int width, int top, int height);
void open_roadmap(const std::string &agent);
bool has_roadmap(const std::string &agent);
bool roadmaps_wanted();
// Keys a room takes for itself. The answer says whether it did.
bool roadmaps_key(int code, unsigned int rune);
bool frames_key(int code, unsigned int rune);
bool exchange_key(int code, unsigned int rune);

// The Exchange: the Extensions of this Line as jacks in the cabinet of their
// workstation, its open calls as numbered cords, and the Lines kept here.
void draw_exchange_room(int width, int top, int height);
// The Pair room: the two assistants that yip pair set up on this Line, each
// with what its own record of the conversation says it is doing.
void draw_pair_room(int width, int top, int height);
// Whether the Line on the board is a pair's.
bool pair_known();
// Whether the board can hand the keyboard to the pane of the first or the
// second assistant, the label of the key that does, and the key itself.
bool pair_reach(int index);
std::string pair_pane_label(int index);
const char *pair_pane_gloss();
void pair_go_first();
void pair_go_second();
bool pair_key(int code, unsigned int rune);
// The Line as the Team room draws it. A workstation of the Line with the
// Extensions it brings, each as the Line calls it; the first is this
// workstation and has no name.
struct Station {
    std::string name;
    std::vector<std::string> extensions;
};
std::vector<Station> line_stations();
// The Central Office of the Line, as far as the board knows it.
void line_office(std::string &address, long long &entry);
// Dialogs the Exchange opens. A name fills the dialog's Extension.
void open_add_extension();
void open_create_line();
void open_trunk();
void open_extension_settings(const std::string &name);
void open_remove_extension(const std::string &name);
void open_launch(const std::string &name);

// The phrase book (F1): what F1 was pressed on, then the words of this board.
// Whether it is open, and its topic, are kept with the dialogs.
bool help_open();
void help_close();
// True once after F1 asked for the book: it then takes the keyboard.
bool help_take_focus();
// The text on what F1 was pressed on: a room or a dialog.
void help_about();
void draw_phrase_book(int width, int top, int height);
// The columns the book takes from the room: none while it is closed, and
// none where it lies over the room on a narrower terminal.
int phrase_book_width(int width);
// A flag for the Board's panes: while the book lies over the room, a click
// on a pane does not bring it above the book.
ImGuiWindowFlags under_book();
// While the book has the keyboard it takes every key.
bool phrase_has_keys();
bool phrase_key(int code, unsigned int rune);
// Enter in the book: the room that shows the chosen word.
bool phrase_can_show();
void phrase_show();
const char *phrase_hint();
// F1 on a single thing. The hint line names what the pointer is on; where
// that name is a word of the book, the book opens at the word. In a dialog
// F1 explains the dialog, so the line promises no word while one has the
// keyboard.
bool phrase_knows(const std::string &term);
void phrase_point(const std::string &term);
// The name of the thing under the pointer when the hint line was last drawn.
// Empty with nothing under it.
const std::string &pointed_term();

// A room's "Advanced" link: the Frame room with the shelves of one subject
// open, the others shut and the list at the first of them. The button is
// for a room, the entry for a menu.
enum Subject { OfLines, OfExtensions, OfCalls, OfTeam };
void open_advanced(Subject subject);
void advanced_button(Subject subject);
void advanced_entry(Subject subject);
extern const char *const advanced_label;

// Jobs: work that was begun in a dialog and left unfinished. The dialog keeps
// it while it is closed, and it waits in a strip above the hint line. A
// dialog holds one job at most, so its dialog names a job.
struct Job {
    int view;
    std::string what, state;
    // 0 waits for the operator's next step, 1 a task of it still runs, 2 its
    // task ended while the dialog was closed, 3 that task failed.
    int mark;
    bool droppable;
    // For a job that is not a dialog's: what the hint line says when it
    // comes or changes, what it says under the pointer, and what its drop
    // mark does. Empty for a dialog's job, which has the strip's own words.
    std::string said, about, drops;
    // Where its work goes in steps: "step 2 of 4". Empty otherwise.
    std::string step;
    // It stands first in the row, so that the row never counts it among
    // those it has no width for: the Team room while it is unlocked.
    bool pinned;
    // The Line it is for, while another Line is on the board. Its name on
    // the row ends with it; what is said of it when it comes does not, so
    // that a change of Line is not news of the job.
    std::string on;
};
inline std::string job_name(const Job &job) { return job.on.empty() ? job.what : job.what + " on " + job.on; }
// What the closed dialogs hold now (bridge.cc).
std::vector<Job> jobs_now();
void resume_job(int view);
void drop_job(int view);
// The strip. It reads the jobs once a frame, before the room is laid out.
void jobs_refresh();
const std::vector<Job> &parked_jobs();
int jobs_row(int height);
void draw_jobs(int width, int y);
// A line for the operator in place of the room's own, for a few seconds,
// and taking it back when it is no longer true.
void announce(const std::string &text);
void withdraw(const std::string &text);
// Whether an Extension of the Line on the board has had no session yet.
// True also while the Line does not list it.
bool extension_unstarted(const std::string &name);

// Calls as the rooms name them. A cord is an open call; its number is its
// place among the calls of the Line, the same in every room.
bool is_broadcast(const LiveCall &call);
bool call_sides(const LiveCall &call, std::string &from, std::string &to);
bool call_is_open(const LiveCall &call);
std::string call_number(int index);
void open_call(int index);

// Where an Extension says it is: its arc, the station its marker stands on
// and the note it left there. False for an Extension without an arc.
struct ArcNow {
    std::string arc, station, note;
    int at, total;
    bool done;
    long long age; // seconds since it was said; -1 when unknown
};
bool arc_now(const std::string &agent, ArcNow &out);
bool is_recent(const std::string &agent);
// True on every other half second while marks may move.
bool pulse_now();

// A pen that writes cells from left to right on a draw list.
struct Pen {
    ImDrawList *draw;
    ImVec2 at;
    void put(const std::string &text, ImU32 ink) {
        draw->AddText(at, ink, text.c_str());
        at.x += cells(text);
    }
    void skip(int n) { at.x += n; }
};
// A name in a column of a width. In recent contact it runs through the
// spectrum; still, it is green.
void put_name(Pen &pen, const std::string &name, int width, bool recent);
// Letters of the Board: r for a note as operator in the selected call, b for
// a broadcast. They rest while a dialog has the keyboard.
bool board_letter(int code, unsigned int rune);
bool dialog_has_keys();
bool note_possible();
void open_note();
void open_compose();
// Text for the operator's clipboard, taken by the Go side.
void copy_text(const std::string &text);

// Widgets. Every menu, list and tooltip gets a frame of box glyphs; call once
// a frame, after everything is drawn.
void frame_popups();

// A form: each label in a left column, its control on the same line. The
// column is as wide as the longest of the labels given; a label that does
// not fit stands on a line of its own above its control. In a narrow window
// every label does. Outside begin_form and end_form a label stands above.
void begin_form(const std::vector<std::string> &labels);
void end_form();
// Draws the label and leaves the cursor where the control begins, with the
// control's width set. A click on the label reaches its control: call
// label_focus() before a text field, label_open() before a list.
void form_label(const char *label);
void label_focus();
void label_open(const char *list);
// The column where controls begin, in cells from the window's left side.
float form_column();
// A part of a form that opens and closes: "▸ More", "▾ More". It carries no
// bar; the label lights up under the pointer.
bool fold(const char *label);
// The How-To library's body: a field to find a recipe, then the recipes, each
// folded until opened.
void howto_body();
// The heading of a page of work that goes in steps: which step it is and the
// page's own title at the left, the way through at the right, "✓━━②┄┄③┄┄④".
// The rail gives way where the window has no width for both.
void step_heading(int step, int total, const std::string &title, ImU32 ink, const char *gloss);
// A label as shown: without the " (optional)" a field's name may end with.
std::string plain_label(const std::string &label, bool *optional = nullptr);
// Text broken into lines of at most a number of cells, at its spaces.
std::vector<std::string> wrap_lines(const std::string &text, int cells);
// A frame of its own inside a form, "┌─ Title ───┐", around a number of rows
// and as wide as given. The answer is the first cell inside it. The cursor is
// left under the frame.
ImVec2 text_box(const char *title, int rows, int outer);
// A command in a frame of its own with a button under it that copies it as
// it stands. The answer is whether the button was pressed; unless told
// otherwise the block puts the command on the clipboard itself.
bool copy_block(const std::string &command, float width, bool copies = true);
// Where a line of a result names a command to run: the words before it, the
// command alone, and the words after it. A line can begin with the command.
bool split_command(const std::string &line, std::string &before, std::string &command, std::string &after);
// A result as a dialog shows it: its words wrapped in the ink given, and each
// command it names in a copy block of its own.
void result_text(const std::string &text, const ImVec4 &ink, float width);

} // namespace sb

#endif
