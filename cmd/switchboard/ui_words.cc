// The phrase book: what F1 was pressed on, then the words of this board, each
// with one line that says what it is. The words of the room on screen come
// first. On a wide terminal the book stands beside the room, which gives it
// the columns; on a narrower one it lies over the right of the room.

#include "ui.h"

#include <algorithm>

namespace sb {

namespace {

struct Word {
    const char *term, *gloss;
    // The room that shows it. RoomCount for a word no room is the place of.
    Room room;
};

// Each gloss says what the hints on the board say of the same word.
const Word words[] = {
    {"Call", "a conversation between two Extensions; one of them has the floor at a time", RoomBoard},
    {"Floor", "whose turn it is to speak in a call", RoomBoard},
    {"Note as operator", "your own words in a call; the floor stays where it is", RoomBoard},
    {"Broadcast", "one message to several Extensions at once, outside any call", RoomBoard},
    {"Line", "a named meeting place for the assistants of one project", RoomExchange},
    {"Extension", "one assistant's seat on a Line; the others call it by its name", RoomExchange},
    {"Workstation", "a computer where Extensions work; the Exchange draws it as a cabinet", RoomExchange},
    {"Jack", "an Extension, as the Exchange draws it in the cabinet of its workstation", RoomExchange},
    {"Cord", "an open call, as the Exchange draws it between two Extensions", RoomExchange},
    {"PBX", "this workstation's own exchange; it keeps a Line running here, with or without a team", RoomExchange},
    {"Trunk", "the link from this workstation to a team's Central Office", RoomExchange},
    {"Central Office", "the server a team shares; each workstation reaches it over its Trunk", RoomExchange},
    {"Bay", "a resource of this workstation that one Extension holds at a time while the others queue; a project Line calls "
            "it a shared machine",
     RoomExchange},
    {"Ringer", "what wakes the session of one Extension when something arrives for it; its card names it under Woken by",
     RoomExchange},
    {"Arc", "the road an assistant posted for its work", RoomRoadmaps},
    {"Station", "a stop on an arc; ◉ marks where the assistant says it is now", RoomRoadmaps},
    {"Frame room", "every single command as a form, for repair and unusual setups", RoomFrames},
    {"Red card", "an invitation for a new workstation: a file, and a string sent by a separate channel", RoomTeam},
    {"Admin vault", "what a team's administrator keeps locked on this workstation; a master password opens it, to install a relay and "
                    "manage who can join",
     RoomTeam},
    {"Pair", "Claude Code and Codex on a Line of their own, each in its own worktree, set up by yip pair", RoomPair},
    {"Context", "what an assistant holds of the conversation at once; a full window is compacted, summed up to make room", RoomPair},
    {"Record", "what an assistant keeps of its own conversation on this workstation; the Pair room reads it, and it goes nowhere else",
     RoomPair},
    {"Pane", "a part of a tmux window with a terminal of its own; yip pair gives one to each assistant and one to the Switchboard",
     RoomPair},
    {"Job", "work you began and left unfinished, in a dialog or on a page of the Team room that waits; it stands in a row under the "
            "room until you open it again",
     RoomCount},
    {"Switchboard", "this board: you watch the calls and step in when needed", RoomCount},
};
const int word_count = sizeof(words) / sizeof(words[0]);

const char *const pane_name = " Phrase book";
// Short enough for a terminal of 80 columns to show all of it.
const char *const book_hint = "Phrase book — the words of this board and their meaning. Esc closes it.";
// Beside the room, the room keeps the columns at which each room still shows
// its two parts side by side, and the book takes the rest up to its own width.
const int room_least = 108, book_most = 66, book_least = 48;
// A word's name stands left of what it means where there is width for both.
const int term_column = 18, beside_least = 50;

int chosen = -1;
// The word F1 was pressed on, until the book has opened at it. A book that
// has just come up is not laid out at once, so the word is brought into view
// in each of its first frames.
int pointed_word = -1, reveal_frames = 0;
// For the frame being drawn: bring the chosen word into view, show the top
// of the book, and take the keyboard back from a room that has just come up.
bool reveal = false, to_top = false, refocus = false;
// The chosen word is brought into view in the frame after this one, once
// the book stands at its top.
bool reveal_next = false;
// Enter in the book led to the room now on screen.
bool led = false;
// As the book was last drawn: over the room, or beside it.
bool over = false;
std::vector<int> keys;
// The room the list was last ordered for: its words come first.
Room ordered_for = RoomCount;
std::vector<int> order;

// The words of the room on screen, then the others, each group as written.
// A book that has just been opened starts at its top and its first word, and
// so does one under which the room was changed. Where Enter in the book led
// to the room, the chosen word stays chosen and the book keeps the keyboard.
void put_in_order(bool fresh) {
    to_top = refocus = false;
    if (!fresh && ordered_for == room && !order.empty()) return;
    const bool moved = !fresh && ordered_for != room, followed = moved && led;
    led = false;
    ordered_for = room;
    order.clear();
    for (int i = 0; i < word_count; ++i)
        if (words[i].room == room) order.push_back(i);
    for (int i = 0; i < word_count; ++i)
        if (words[i].room != room) order.push_back(i);
    if (!followed || chosen < 0) chosen = order.front();
    to_top = true;
    reveal = false;
    reveal_next = refocus = followed;
}

int here_count() {
    int n = 0;
    for (int i = 0; i < word_count; ++i) n += words[i].room == room ? 1 : 0;
    return n;
}

void heading(const char *text) {
    ImGui::Dummy(ImVec2(1, 1));
    ImGui::TextColored(fore_blue, "%s", text);
}

// One word: its name, and what it is on as many rows as that takes. In a
// narrow book the name has a row of its own. The whole of it can be clicked.
void word_row(int index, float width) {
    const Word &w = words[index];
    const bool beside = width >= beside_least;
    const int indent = beside ? 2 + term_column : 4;
    const auto lines = wrap_lines(w.gloss, std::max(12, static_cast<int>(width) - indent - 1));
    const int rows = static_cast<int>(lines.size()) + (beside ? 0 : 1);
    const bool selected = index == chosen;
    ImGui::PushID(index);
    if (ImGui::Selectable("##word", selected, 0, ImVec2(std::max(1.f, width - 1), static_cast<float>(rows)))) chosen = index;
    // The book scrolls no further than the chosen word needs. Its first word
    // shows what stands above the list, its last what stands below.
    if (selected && reveal) {
        if (index == order.front()) ImGui::SetScrollY(0);
        else if (index == order.back()) ImGui::SetScrollY(ImGui::GetScrollMaxY());
        else ImGui::ScrollToBringRectIntoView(ImGui::GetCurrentWindow(), ImRect(ImGui::GetItemRectMin(), ImGui::GetItemRectMax()));
    }
    if (ImGui::IsItemHovered()) hint(book_hint);
    if (ImGui::IsItemVisible()) {
        const auto origin = ImGui::GetItemRectMin();
        auto *draw = ImGui::GetWindowDrawList();
        draw->AddText(origin, selected ? ImU32(fore_yellow) : ImU32(fore_muted), selected ? "▸" : " ");
        draw->AddText(ImVec2(origin.x + 2, origin.y), selected ? ImU32(fore_yellow) : ImU32(fore_blue), w.term);
        for (size_t i = 0; i < lines.size(); ++i)
            draw->AddText(ImVec2(origin.x + indent, origin.y + i + (beside ? 0 : 1)), ImGui::GetColorU32(ImGuiCol_Text), lines[i].c_str());
    }
    ImGui::PopID();
}

// How the words fit together, top to bottom: the Extensions of this
// workstation on its PBX, the Trunk, the Central Office, and another
// workstation on the far side. A light travels down the Trunk; still, the
// picture says the same.
void how_they_fit(float width) {
    struct Row {
        const char *wire, *label;
    };
    static const Row rows[] = {
        {"Extension ─┐", ""},
        {"Extension ─┴─ PBX", "this workstation"},
        {"               ║ Trunk", ""},
        {"         Central Office", "a team's server"},
        {"               ║ Trunk", ""},
        {"Extension ─┬─ PBX", "another workstation"},
        {"Extension ─┘", ""},
    };
    const int count = sizeof(rows) / sizeof(rows[0]);
    const auto origin = ImGui::GetCursorScreenPos();
    ImGui::Dummy(ImVec2(std::max(1.f, width - 1), static_cast<float>(count)));
    if (!ImGui::IsItemVisible()) return;
    auto *draw = ImGui::GetWindowDrawList();
    for (int i = 0; i < count; ++i) {
        draw->AddText(ImVec2(origin.x, origin.y + i), ImGui::GetColorU32(ImGuiCol_Text), rows[i].wire);
        // What the thing is stands two cells after it, where it fits.
        const int at = cells(rows[i].wire) + 2;
        if (*rows[i].label && at + cells(rows[i].label) < static_cast<int>(width))
            draw->AddText(ImVec2(origin.x + at, origin.y + i), fore_muted, rows[i].label);
    }
    if (!motion()) return;
    // Four beats: the near Trunk, the Central Office, the far Trunk, a rest.
    const int beat = static_cast<int>(ImGui::GetTime() * 3) % 4;
    if (beat == 0) draw->AddText(ImVec2(origin.x + 15, origin.y + 2), fore_bright, "║");
    if (beat == 1) draw->AddText(ImVec2(origin.x + 9, origin.y + 3), fore_bright, "Central Office");
    if (beat == 2) draw->AddText(ImVec2(origin.x + 15, origin.y + 4), fore_bright, "║");
}

void take_keys() {
    for (int key : keys) {
        const auto at = std::find(order.begin(), order.end(), chosen);
        int index = at == order.end() ? 0 : static_cast<int>(at - order.begin());
        const int step = key == 261 ? -1 : key == 262 ? 1 : key == 263 ? -5 : key == 264 ? 5 : 0;
        if (step) {
            index = std::max(0, std::min(static_cast<int>(order.size()) - 1, index + step));
            chosen = order[index];
            reveal = true;
        } else if (key == 13) {
            phrase_show();
        }
    }
    keys.clear();
}

} // namespace

const char *phrase_hint() { return book_hint; }

bool phrase_knows(const std::string &term) {
    for (int i = 0; i < word_count; ++i)
        if (term == words[i].term) return true;
    return false;
}

void phrase_point(const std::string &term) {
    pointed_word = -1;
    for (int i = 0; i < word_count; ++i)
        if (term == words[i].term) pointed_word = i;
}

int phrase_book_width(int width) {
    return help_open() && width - room_least >= book_least ? std::min(book_most, width - room_least) : 0;
}

ImGuiWindowFlags under_book() { return help_open() && over ? ImGuiWindowFlags_NoBringToFrontOnFocus : 0; }

bool phrase_has_keys() {
    if (!help_open()) return false;
    const auto &g = *ImGui::GetCurrentContext();
    return !g.OpenPopupStack.Size && g.NavWindow && g.NavWindow->RootWindow == ImGui::FindWindowByName(pane_name);
}

// Enter leads to the room that shows the chosen word. A book that lies over
// the room closes to let it be seen; one beside the room stays.
bool phrase_can_show() {
    if (!help_open() || chosen < 0) return false;
    const Room place = words[chosen].room;
    return place != RoomCount && room_built(place) && (place != room || over);
}

void phrase_show() {
    if (!phrase_can_show()) return;
    const Room before = room;
    enter_room(words[chosen].room);
    if (over) help_close();
    else led = room != before;
}

void draw_phrase_book(int width, int top, int height) {
    if (!help_open()) {
        keys.clear();
        ordered_for = RoomCount;
        over = false;
        pointed_word = -1;
        reveal_frames = 0;
        return;
    }
    const bool fresh = help_take_focus();
    put_in_order(fresh);
    if (pointed_word >= 0) {
        // The book opens at its top, as always, with the word chosen; the
        // frame after this one brings the word into view.
        chosen = pointed_word;
        pointed_word = -1;
        reveal_frames = 4;
    }
    const int beside = phrase_book_width(width);
    const int w = beside ? beside : std::min(book_most, width - 1);
    const bool lies_over = !beside;
    ImGui::SetNextWindowPos(ImVec2(static_cast<float>(width - 1 - w), static_cast<float>(top)), ImGuiCond_Always);
    ImGui::SetNextWindowSize(ImVec2(static_cast<float>(w), static_cast<float>(height)), ImGuiCond_Always);
    // A book that comes to lie over the room is brought above its panes.
    if (fresh || refocus || (lies_over && !over)) ImGui::SetNextWindowFocus();
    over = lies_over;
    bool open = true;
    // The book closes and does not fold: its title row alone would lie over
    // the title of the room.
    const bool expanded = begin_pane(pane_name, ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoScrollbar |
                                                    ImGuiWindowFlags_NoScrollWithMouse,
                                     &open);
    pane_frame("Phrase book", expanded, true, false);
    if (expanded) {
        // The body leaves two cells inside the frame at the left and one at
        // the right. Its last column is the scrollbar's; the text keeps a
        // cell clear of it.
        const float inner = std::max(1.f, w - 6.f), text = std::max(1.f, inner - 4);
        ImGui::SetCursorPos(ImVec2(3, 2));
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(1, 0));
        if (ImGui::BeginChild("##book", ImVec2(inner, std::max(1.f, height - 3.f)), false,
                              ImGuiWindowFlags_NoBackground | ImGuiWindowFlags_AlwaysUseWindowPadding)) {
            ImGui::Indent(1);
            ImGui::PushTextWrapPos(text + 1);
            if (to_top) ImGui::SetScrollY(0);
            help_about();
            const int here = here_count();
            for (size_t i = 0; i < order.size(); ++i) {
                if (i == 0 && here > 0) heading("WORDS USED HERE");
                if (static_cast<int>(i) == here) heading(here > 0 ? "OTHER WORDS ON THIS BOARD" : "THE WORDS ON THIS BOARD");
                word_row(order[i], text);
            }
            heading("HOW THEY FIT");
            how_they_fit(text);
            ImGui::Dummy(ImVec2(1, 1));
            ImGui::PopTextWrapPos();
            ImGui::Unindent(1);
        }
        ImGui::EndChild();
        ImGui::PopStyleVar();
    }
    ImGui::End();
    if (!open) help_close();
    reveal = reveal_next || reveal_frames > 0;
    reveal_next = false;
    if (reveal_frames > 0) --reveal_frames;
    take_keys();
}

// While the book has the keyboard it takes every key, so that the letters of
// the room under it rest. The arrows and the page keys move the choice.
bool phrase_key(int code, unsigned int) {
    if (!phrase_has_keys()) return false;
    if (code == 261 || code == 262 || code == 263 || code == 264 || code == 13) keys.push_back(code);
    return true;
}

} // namespace sb
