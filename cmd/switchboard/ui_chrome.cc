// The chrome around a room: the Line and its lamps at the right of the menu
// bar, the room tabs, the line that explains what is under the pointer, and
// the key bar.

#include "ui.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>

namespace sb {

Room room = RoomBoard;
std::string pbx_lamp, trunk_lamp, trunk_text;

namespace {

std::string hint_text, selected_text, said;
// What the hint line named under the pointer in the last frame.
std::string pointed;
double said_until = 0;
bool quit_asked = false;
std::vector<bool> pane_stack;

const char *const room_names[RoomCount] = {"Board", "Exchange", "Roadmaps", "Team", "Frame room", "Pair"};
const char *const room_keys[RoomCount] = {"F2", "F3", "F4", "F5", "F6", "F7"};
const char *const room_hints[RoomCount] = {
    "Board — the calls on this Line, the conversation you selected, and who is on the Line.",
    "Exchange — the workstations of this Line with their Extensions, its open calls, and the Lines kept on this workstation.",
    "Arc — the road an assistant posted for its work. Stations are its stops; ◉ marks where it says it is now.",
    "Team — the workstations that share this Line through a Central Office.",
    "Frame room — where every wire of the exchange ends: each single command as a form, for repair and unusual setups.",
    "Pair — Claude Code and Codex at work on this Line: what each is doing, as its own record of the conversation says.",
};

const ImVec4 clear_ink(0, 0, 0, 0);

ImGuiWindowFlags strip_flags() {
    return ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoScrollbar |
           ImGuiWindowFlags_NoScrollWithMouse | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus |
           ImGuiWindowFlags_NoNav | ImGuiWindowFlags_NoFocusOnAppearing;
}

// A key and what it does, in two inks. Clicking it does the same thing. The
// text goes on the list drawn above every window, one column left of the
// button: the text backend shows a glyph one cell right of where it is put.
bool key_item(const char *key, const char *label, bool enabled = true, const char *gloss = nullptr) {
    const std::string text = std::string(key) + " " + label;
    const auto at = ImGui::GetCursorScreenPos();
    ImGui::PushID(text.c_str());
    const bool pressed = ImGui::InvisibleButton("##key", ImVec2(static_cast<float>(cells(text)), 1)) && enabled;
    const bool hovered = enabled && ImGui::IsItemHovered();
    if (gloss && ImGui::IsItemHovered()) hint(gloss);
    ImGui::PopID();
    auto *draw = ImGui::GetForegroundDrawList();
    draw->AddText(ImVec2(at.x - 1, at.y), hovered ? ImU32(fore_bright) : ImU32(fore_yellow), key);
    draw->AddText(ImVec2(at.x + cells(key), at.y), hovered ? ImU32(fore_bright) : ImGui::GetColorU32(ImGuiCol_Text), label);
    return pressed;
}

void lamp(const char *glyph, const std::string &text, const std::string &state, const char *gloss) {
    const ImVec4 ink = state == "on" ? static_cast<ImVec4>(fore_green)
                       : state == "warn" ? static_cast<ImVec4>(fore_yellow)
                       : state == "off" ? static_cast<ImVec4>(fore_red)
                                        : static_cast<ImVec4>(fore_muted);
    // A lamp that wants attention blinks. Still, its colour says it.
    const bool dark = state == "warn" && motion() && static_cast<int>(ImGui::GetTime() * 2) % 2 == 1;
    ImGui::BeginGroup();
    ImGui::TextColored(dark ? static_cast<ImVec4>(fore_muted) : ink, "%s", glyph);
    ImGui::SameLine(0, 1);
    ImGui::TextColored(state.empty() ? static_cast<ImVec4>(fore_muted) : ImGui::GetStyleColorVec4(ImGuiCol_Text), "%s", text.c_str());
    ImGui::EndGroup();
    if (ImGui::IsItemHovered()) hint(gloss);
}

} // namespace

bool motion() {
    static const bool still = [] {
        const char *v = std::getenv("YIP_REDUCED_MOTION");
        return v && *v;
    }();
    return !still;
}

int cells(const std::string &text) {
    int n = 0;
    for (unsigned char c : text) n += (c & 0xc0) != 0x80 ? 1 : 0;
    return n;
}

std::string fit(const std::string &text, int width) {
    if (width <= 0) return "";
    if (cells(text) <= width) return text;
    int n = 0;
    size_t i = 0;
    for (; i < text.size(); ++i) {
        if ((static_cast<unsigned char>(text[i]) & 0xc0) != 0x80 && n++ == width - 1) break;
    }
    return text.substr(0, i) + "…";
}

std::string span_text(long long seconds) {
    if (seconds < 60) return std::to_string(std::max<long long>(0, seconds)) + " s";
    if (seconds < 3600) return std::to_string(seconds / 60) + " min";
    if (seconds < 86400) return std::to_string(seconds / 3600) + " h";
    return std::to_string(seconds / 86400) + " d";
}

// The Exchange and the Team room show a Line and the Frame room runs
// commands on one, so all three need a Line to be on. The Pair room needs
// the Line of a pair.
bool room_built(Room r) {
    if (r == RoomPair) return live && pair_known();
    return r == RoomBoard || r == RoomRoadmaps || ((r == RoomFrames || r == RoomExchange || r == RoomTeam) && live);
}

void enter_room(Room r) {
    if (r >= 0 && r < RoomCount && room_built(r)) room = r;
}

void hint(const char *text) { hint_text = text; }
void hint_selected(const char *text) { selected_text = text; }

const std::string &pointed_term() { return pointed; }

void announce(const std::string &text) {
    said = text;
    said_until = ImGui::GetTime() + 8;
}

void withdraw(const std::string &text) {
    if (said == text) said_until = 0;
}

// The key bar, the hint line on a terminal of twenty rows or more, and the
// jobs strip while a job waits.
int rows_below(int height) { return (height >= 20 ? 2 : 1) + jobs_row(height); }

bool begin_room_pane(const char *name, const char *title, ImVec2 position, ImVec2 size, ImGuiWindowFlags flags) {
    ImGui::SetNextWindowPos(position, ImGuiCond_Always);
    ImGui::SetNextWindowSize(size, ImGuiCond_Always);
    if (reset_layout) ImGui::SetNextWindowCollapsed(false);
    const bool expanded = begin_pane(name, ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoScrollbar |
                                               ImGuiWindowFlags_NoScrollWithMouse | ImGuiWindowFlags_NoBringToFrontOnFocus | flags);
    pane_frame(title, expanded);
    if (expanded) clip_pane_content();
    pane_stack.push_back(expanded);
    return expanded;
}

bool begin_body(const char *id, ImVec2 first_cell, ImVec2 size) {
    ImGui::SetCursorScreenPos(ImVec2(first_cell.x - 1, first_cell.y));
    const bool visible = ImGui::BeginChild(id, size, false, ImGuiWindowFlags_NoBackground);
    if (visible) ImGui::Indent(1);
    return visible;
}

void end_body() { ImGui::EndChild(); }

void end_room_pane() {
    if (pane_stack.back()) ImGui::PopClipRect();
    pane_stack.pop_back();
    ImGui::End();
}

// Drawn inside the menu bar, at its right end: the Line, which opens a list
// to change it, then a lamp for the workstation's PBX and one for its Trunk.
void header_status(int width) {
    if (!live) return;
    const bool pbx = pbx_label(live_line);
    const std::string name = pbx ? live_line.substr(std::strlen("PBX · ")) : live_line;
    std::string trunk = trunk_text.substr(0, trunk_text.find(" · "));
    if (trunk_lamp.empty()) trunk = "no Trunk";
    else trunk = "Trunk " + trunk;
    const bool show_pbx = !pbx_lamp.empty();
    const bool show_trunk = pbx || !trunk_lamp.empty();
    int total = 5 + cells(name) + 2;
    if (show_pbx) total += 3 + 5;
    if (show_trunk) total += 3 + 2 + cells(trunk);
    const float start = ImGui::GetCursorPosX();
    bool lamps = true;
    if (width - total - 2 < start + 2) {
        lamps = false;
        total = 5 + cells(name) + 2;
    }
    if (width - total - 2 < start + 2 || name.empty()) return;
    ImGui::SameLine(static_cast<float>(width - total - 2));
    ImGui::TextColored(fore_muted, "%s", "Line");
    ImGui::SameLine(0, 1);
    ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_yellow));
    const bool open = ImGui::BeginMenu((name + " ▾###line-picker").c_str());
    ImGui::PopStyleColor();
    if (ImGui::IsItemHovered())
        hint("Line — a named meeting place for assistants. Choose another one here.");
    if (open) {
        // The Line on the board carries a mark.
        for (const auto *group : {&known_lines, &pbx_lines}) {
            if (group->empty()) continue;
            ImGui::TextColored(fore_muted, "%s", group == &known_lines ? "Project Lines" : "Workstation PBX Lines");
            for (const auto &line : *group)
                if (ImGui::MenuItem(((line == live_line ? "● " : "  ") + line).c_str()) && line != live_line) switch_line(line);
        }
        ImGui::EndMenu();
    }
    if (!lamps) return;
    if (show_pbx) {
        ImGui::SameLine(0, 3);
        lamp("●", "PBX", pbx_lamp,
             pbx_lamp == "off" ? "PBX — this workstation's own exchange. It is stopped; Start workstation PBX in the Frame room starts it."
                               : "PBX — this workstation's own exchange. It keeps the Line running here, with or without a team.");
    }
    if (show_trunk) {
        ImGui::SameLine(0, 3);
        lamp(trunk_lamp.empty() ? "○" : "⇅", trunk, trunk_lamp,
             trunk_lamp.empty() ? "Trunk — the link from this workstation to a team's Central Office. This Line has none; it works on this workstation only."
                                : "Trunk — the link from this workstation to the team's Central Office, which other workstations share.");
    }
}

void room_tabs(int width) {
    ImGui::SetNextWindowPos(ImVec2(0, 1), ImGuiCond_Always);
    ImGui::SetNextWindowSize(ImVec2(static_cast<float>(width), 1), ImGuiCond_Always);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowMinSize, ImVec2(1, 1));
    if (ImGui::Begin("##room-tabs", nullptr, strip_flags() | ImGuiWindowFlags_NoBackground)) {
        ImGui::SetCursorPos(ImVec2(1, 0));
        for (int i = 0; i < RoomCount; ++i) {
            const Room r = static_cast<Room>(i);
            if (!room_built(r)) continue;
            const bool current = r == room;
            ImGui::PushStyleColor(ImGuiCol_Button, current ? static_cast<ImVec4>(back_select) : clear_ink);
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, static_cast<ImVec4>(back_hover));
            ImGui::PushStyleColor(ImGuiCol_ButtonActive, static_cast<ImVec4>(back_hover));
            ImGui::PushStyleColor(ImGuiCol_Text, current ? static_cast<ImVec4>(fore_yellow) : static_cast<ImVec4>(fore_blue));
            if (ImGui::ButtonEx((std::string(" ") + room_names[i] + " ").c_str(), ImVec2(0, 0), ImGuiButtonFlags_YipPlain))
                enter_room(r);
            ImGui::PopStyleColor(4);
            if (ImGui::IsItemHovered()) hint(room_hints[i]);
            ImGui::SameLine(0, 1);
        }
    }
    ImGui::End();
    ImGui::PopStyleVar(2);
}

// The rows under the room. They are drawn on the list above every window: a
// pane's scrollbar reaches one row past its frame.
void bottom_rows(int width, int height) {
    auto *top = ImGui::GetForegroundDrawList();
    const bool hint_row = height >= 20;
    if (jobs_row(height)) draw_jobs(width, height - (hint_row ? 3 : 2));
    // The thing the line is about: the one under the pointer, or else, when
    // nothing was just announced, the one the keys selected.
    const bool told = ImGui::GetTime() < said_until;
    const std::string about = !hint_text.empty() ? hint_text : told ? "" : selected_text;
    if (hint_row) {
        // With nothing to be about the line says what the board has just
        // told the operator, for a few seconds, and then what has the
        // keyboard: the phrase book, or the room.
        const std::string whole = !about.empty() ? about : told ? said : phrase_has_keys() ? phrase_hint() : room_hints[room];
        const float y = static_cast<float>(height - 2);
        // Where that thing has a word in the phrase book,
        // the end of the line says that F1 leads to it, unless F1 would do
        // something else: close the book, or explain the dialog that has
        // the keyboard. The explanation comes first: on a line without the
        // width for both, it stands alone.
        const size_t named = about.find(" — ");
        const std::string word = named == std::string::npos ? "" : about.substr(0, named);
        const int cue = !word.empty() && phrase_knows(word) && !phrase_has_keys() && !dialog_has_keys() ? 3 + cells(word) : 0;
        const bool with_cue = cue && cells(whole) + 2 + cue <= width - 5;
        if (with_cue) {
            top->AddText(ImVec2(static_cast<float>(width - 2 - cue), y), fore_yellow, "F1");
            top->AddText(ImVec2(static_cast<float>(width - 2 - cue + 3), y), fore_muted, word.c_str());
        }
        const std::string text = fit(whole, width - 5);
        const size_t dash = text.find(" — ");
        top->AddText(ImVec2(0, y), fore_muted, "▪");
        if (dash == std::string::npos) {
            top->AddText(ImVec2(2, y), fore_muted, text.c_str());
        } else {
            const std::string term = text.substr(0, dash);
            top->AddText(ImVec2(2, y), fore_blue, term.c_str());
            top->AddText(ImVec2(2.f + cells(term), y), fore_muted, text.c_str() + dash);
        }
    }
    {
        const size_t named = about.find(" — ");
        pointed = named == std::string::npos ? "" : about.substr(0, named);
    }
    hint_text.clear();
    selected_text.clear();
    const float bar = static_cast<float>(height - 1);
    top->AddRectFilled(ImVec2(0, bar), ImVec2(static_cast<float>(width - 1), bar), back_bar);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowMinSize, ImVec2(1, 1));
    ImGui::SetNextWindowPos(ImVec2(0, bar), ImGuiCond_Always);
    ImGui::SetNextWindowSize(ImVec2(static_cast<float>(width), 1), ImGuiCond_Always);
    if (ImGui::Begin("##key-bar", nullptr, strip_flags() | ImGuiWindowFlags_NoBackground)) {
        const float quit_at = static_cast<float>(width - 7);
        ImGui::SetCursorPos(ImVec2(1, 0));
        if (key_item("F1", "Help")) board_help();
        // On a narrow terminal the bar holds Help, the rooms it has the width
        // for, and Quit. The keys of the rooms work whether they are on it.
        for (int i = 0; i < RoomCount; ++i) {
            const Room r = static_cast<Room>(i);
            if (!room_built(r)) continue;
            ImGui::SameLine(0, 2);
            if (ImGui::GetCursorPosX() + cells(room_keys[i]) + 1 + cells(room_names[i]) + 2 > quit_at) break;
            if (key_item(room_keys[i], room_names[i])) enter_room(r);
        }
        ImGui::SameLine(0, 2);
        if (ImGui::GetCursorPosX() + 3 < quit_at) top->AddText(ImVec2(ImGui::GetCursorScreenPos().x - 1, bar), fore_muted, "│");
        ImGui::Dummy(ImVec2(1, 1));
        // A key with a gloss can be clicked; it does what the key does.
        struct Key {
            const char *key, *label, *gloss;
            void (*press)();
        };
        static const Key board_keys[] = {
            {"n p", "Call", nullptr, nullptr},
            {"r", "Note as operator", "Note as operator — your own words in the selected call. The floor stays where it is.", open_note},
            {"b", "Broadcast", "Broadcast — one message to several Extensions at once, outside any call.", open_compose},
            {"F8", "Add Extension", nullptr, nullptr},
            {"1 2", "Fold panes", nullptr, nullptr}};
        static const Key roadmap_keys[] = {{"↑↓", "Station", nullptr, nullptr}, {"n p", "Lane", nullptr, nullptr}, {"Enter", "Fold", nullptr, nullptr}, {"c", "Open its call", nullptr, nullptr}};
        static const Key frame_keys[] = {{"/", "Find", nullptr, nullptr}, {"↑↓", "Form", nullptr, nullptr}, {"Enter", "Open", nullptr, nullptr}, {"F9", "Review", nullptr, nullptr}, {"F10", "Apply", nullptr, nullptr}};
        static const Key exchange_keys[] = {{"↑↓", "Select", nullptr, nullptr}, {"Enter", "Open", nullptr, nullptr},
                                            {"F8", "Add Extension", nullptr, nullptr},
                                            {"n", "New Line", "Line — a named meeting place for the assistants of one project. This makes a new one.", open_create_line}};
        // While the phrase book has the keyboard the keys of the room rest,
        // and the bar holds the book's own.
        static const Key book_keys[] = {{"Esc", "Close", nullptr, help_close}, {"↑↓", "Word", nullptr, nullptr},
                                        {"Enter", "Show it", "Phrase book — Enter leads to the room that shows the selected word.", phrase_show}};
        // The Pair room shows, and where the board runs in tmux its two keys
        // lead to the panes of the assistants, named for whom they lead to.
        const std::string first_pane = pair_pane_label(0), second_pane = pair_pane_label(1);
        const Key pair_keys[] = {{"1", first_pane.c_str(), pair_pane_gloss(), pair_go_first}, {"2", second_pane.c_str(), pair_pane_gloss(), pair_go_second}};
        const bool book = phrase_has_keys();
        const Key *list = book ? book_keys : room == RoomRoadmaps ? roadmap_keys : room == RoomFrames ? frame_keys : room == RoomExchange ? exchange_keys : room == RoomPair ? pair_keys : board_keys;
        // The Team room has no keys of its own: its page is a form.
        const int count = book ? 3 : room == RoomTeam ? 0 : room == RoomPair ? 2 : room == RoomRoadmaps || room == RoomExchange ? 4 : 5;
        for (int i = 0; i < count; ++i) {
            // A key is on the bar while it does something.
            if (list[i].press == open_note && !note_possible()) continue;
            if (list[i].press == phrase_show && !phrase_can_show()) continue;
            if (list[i].press == pair_go_first && !pair_reach(0)) continue;
            if (list[i].press == pair_go_second && !pair_reach(1)) continue;
            if (list[i].press && !live && !book) continue;
            const float need = static_cast<float>(cells(list[i].key) + 1 + cells(list[i].label) + 2);
            ImGui::SameLine(0, 2);
            if (ImGui::GetCursorPosX() + need > quit_at) break;
            if (key_item(list[i].key, list[i].label, list[i].press != nullptr, list[i].gloss)) list[i].press();
        }
        ImGui::SameLine(quit_at);
        if (key_item("q", "Quit")) quit_asked = true;
    }
    ImGui::End();
    ImGui::PopStyleVar(2);
}

} // namespace sb

using namespace sb;

extern "C" void board_lamps(const char *pbx, const char *trunk, const char *text) {
    pbx_lamp = pbx;
    trunk_lamp = trunk;
    trunk_text = text;
}
extern "C" void board_room(int index) { enter_room(static_cast<Room>(index)); }
// The word a room is asked for with: the first of its name, in small letters.
static std::string room_word(int index) {
    std::string word;
    for (const char *p = room_names[index]; *p && *p != ' '; ++p) word += static_cast<char>(*p >= 'A' && *p <= 'Z' ? *p - 'A' + 'a' : *p);
    return word;
}
extern "C" int board_room_named(const char *word) {
    for (int i = 0; i < RoomCount; ++i)
        if (room_word(i) == word) return i;
    return -1;
}
extern "C" const char *board_room_words(void) {
    static std::string words;
    words.clear();
    for (int i = 0; i < RoomCount; ++i) words += (i ? ", " : "") + room_word(i);
    return words.c_str();
}
// An empty sentence takes back what was said.
extern "C" void board_announce(const char *text) {
    if (*text) announce(text);
    else said_until = 0;
}
// Keys the room on screen takes for itself. The answer says whether it did.
extern "C" int board_room_key(int code, unsigned int rune) {
    if (board_editing()) return 0;
    if (phrase_key(code, rune)) return 1;
    return (room == RoomRoadmaps && roadmaps_key(code, rune)) || (room == RoomFrames && frames_key(code, rune)) ||
                   (room == RoomExchange && exchange_key(code, rune)) || (room == RoomBoard && board_letter(code, rune)) ||
                   (room == RoomPair && pair_key(code, rune))
               ? 1
               : 0;
}
extern "C" int board_room_current() { return room; }
extern "C" int board_take_quit() {
    const bool asked = quit_asked;
    quit_asked = false;
    return asked ? 1 : 0;
}
