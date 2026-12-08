// The Exchange room: the Extensions of the Line on the board as jacks in the
// cabinet of the workstation they work on, its open calls as numbered cords,
// and the Lines kept on this workstation. Whatever is selected has its card
// at the right, with the things that can be done to it.

#include "ui.h"

#include <algorithm>
#include <cstring>
#include <ctime>

namespace sb {

namespace {

struct Jack {
    std::string name, workstation, assistant, wake, folder, profile, branch, busy, state;
    long long contact;
    bool launch;
};
struct LineCard {
    std::string name, kind;
    int extensions;
    bool paused;
};
std::vector<Jack> jacks, incoming_jacks;
std::vector<LineCard> line_cards, incoming_lines;

// What the card shows: an Extension, a cord or a Line. An Extension is known
// by its workstation and its name, a cord by its call, a Line by its name.
enum Kind { Nothing, AnExtension, ACord, ALine };
struct Stop {
    Kind kind;
    std::string key;
};
Stop chosen{Nothing, ""};
bool reveal = false;
std::vector<int> keys;

const int jack_width = 20;
const char *const pbx_prefix = "PBX · ";

std::string jack_key(const Jack &j) { return j.workstation + "\x1f" + j.name; }

const Jack *jack_of(const std::string &key) {
    for (const auto &j : jacks)
        if (jack_key(j) == key) return &j;
    return nullptr;
}

const LineCard *line_of(const std::string &name) {
    for (const auto &l : line_cards)
        if (l.name == name) return &l;
    return nullptr;
}

int call_of(const std::string &id) {
    for (size_t i = 0; i < live_calls.size(); ++i)
        if (live_calls[i].id == id) return static_cast<int>(i);
    return -1;
}

std::string plain_line(const std::string &name) {
    return pbx_label(name) ? name.substr(std::strlen(pbx_prefix)) : name;
}

std::string count_of(int n, const char *one, const char *many) {
    return std::to_string(n) + " " + (n == 1 ? one : many);
}

// The cords plugged into a jack: its open calls, by their numbers.
std::vector<int> cords_of(const std::string &name) {
    std::vector<int> out;
    for (size_t i = 0; i < live_calls.size(); ++i) {
        std::string from, to;
        const auto &call = live_calls[i];
        if (call_is_open(call) && !is_broadcast(call) && call_sides(call, from, to) && (from == name || to == name))
            out.push_back(static_cast<int>(i));
    }
    return out;
}

// The rows of the cords table: every open call and every broadcast that
// still waits for someone.
std::vector<int> cords() {
    std::vector<int> out;
    for (size_t i = 0; i < live_calls.size(); ++i)
        if (call_is_open(live_calls[i])) out.push_back(static_cast<int>(i));
    return out;
}

bool remote_name(const std::string &name) {
    for (const auto &j : jacks)
        if (j.name == name) return !j.workstation.empty();
    return false;
}

bool known_name(const std::string &name) {
    for (const auto &j : jacks)
        if (j.name == name) return true;
    return false;
}

bool any_remote() {
    for (const auto &j : jacks)
        if (!j.workstation.empty()) return true;
    return false;
}

// Whether a cord leaves this workstation. Empty when the Line does not say.
std::string route_of(const LiveCall &call) {
    std::string from, to;
    if (!call_sides(call, from, to) || !known_name(from) || !known_name(to)) return "";
    return remote_name(from) || remote_name(to) ? "Trunk" : "here";
}

const char *lamp_of(const Jack &j) {
    if (j.state == "contact") return pulse_now() ? "◎" : "◉";
    if (j.state == "unset") return "◌";
    if (j.state == "retired") return "⊘";
    return "○";
}

// What the third row of a jack says: when it was last heard from.
std::string contact_text(const Jack &j) {
    if (j.state == "contact") return "in contact";
    if (j.state == "unset") return "no session yet";
    if (j.state == "retired") return "retired";
    if (j.state == "remote") return "";
    if (j.contact > 0) return "quiet " + span_text(std::max<long long>(0, std::time(nullptr) - j.contact));
    return "quiet";
}

void choose(Kind kind, const std::string &key) {
    chosen = Stop{kind, key};
    reveal = true;
}

// The card follows something that exists. When what it showed has gone, it
// moves to the first Extension here, or to the Line on the board.
void seed() {
    const bool there = (chosen.kind == AnExtension && jack_of(chosen.key)) || (chosen.kind == ACord && call_of(chosen.key) >= 0) ||
                       (chosen.kind == ALine && line_of(chosen.key));
    if (there) return;
    if (!jacks.empty()) chosen = Stop{AnExtension, jack_key(jacks.front())};
    else if (line_of(live_line)) chosen = Stop{ALine, live_line};
    else chosen = Stop{Nothing, ""};
}

bool is_chosen(Kind kind, const std::string &key) { return chosen.kind == kind && chosen.key == key; }

// One row of text in the scrolling body, written with a pen.
bool row(float width, Pen &pen) {
    const ImVec2 at = ImGui::GetCursorScreenPos();
    ImGui::Dummy(ImVec2(std::max(1.f, width), 1));
    pen = Pen{ImGui::GetWindowDrawList(), at};
    return ImGui::IsItemVisible();
}

void blank() { ImGui::Dummy(ImVec2(1, 1)); }

void head(const char *title, const std::string &gloss, float width) {
    Pen pen{};
    if (!row(width, pen)) return;
    pen.put(title, fore_blue);
    pen.skip(2);
    pen.put(fit(gloss, static_cast<int>(width) - cells(title) - 3), fore_muted);
}

void rule(float width) {
    Pen pen{};
    if (!row(width, pen)) return;
    std::string line;
    for (int x = 0; x < static_cast<int>(width) - 1; ++x) line += "─";
    pen.put(line, fore_faint);
}

// ------------------------------------------------------------ the cabinets

struct Cabinet {
    std::string title, sub;
    std::vector<const Jack *> seats;
    // The jacks stand in columns; pitch is the rows from one shelf of jacks to
    // the next. The box is as tall as the tallest on its row of cabinets.
    int columns, width, rows, pitch;
    float x, y;
};

void jack_cell(const Jack &j, ImVec2 at, int rows, std::vector<Stop> &stops) {
    const std::string key = jack_key(j);
    const bool selected = is_chosen(AnExtension, key);
    ImGui::SetCursorScreenPos(at);
    ImGui::PushID(key.c_str());
    if (ImGui::Selectable("##jack", selected, 0, ImVec2(jack_width - 1, static_cast<float>(rows)))) choose(AnExtension, key);
    if (selected && reveal) ImGui::SetScrollHereY(0.4f);
    if (ImGui::IsItemHovered())
        hint(j.workstation.empty() ? "Extension — one assistant's seat on a Line. Select it to see where it works and what it is in."
                                   : "Extension — one assistant's seat on a Line. This one works on another workstation.");
    if (ImGui::IsItemVisible()) {
        auto *draw = ImGui::GetWindowDrawList();
        const bool contact = j.state == "contact";
        const bool faded = j.state == "unset" || j.state == "retired";
        Pen pen{draw, at};
        pen.put(lamp_of(j), contact ? ImU32(fore_green) : ImU32(fore_muted));
        pen.skip(1);
        std::string plugs;
        for (int i : cords_of(j.name)) plugs += call_number(i);
        const int name_room = jack_width - 3 - (plugs.empty() ? 0 : cells(plugs) + 1);
        const std::string name = fit(j.name, std::max(3, name_room));
        if (faded) pen.put(name, fore_muted);
        else put_name(pen, name, cells(name), contact);
        if (!plugs.empty()) {
            pen.skip(1);
            pen.put(plugs, fore_yellow);
        }
        if (!j.assistant.empty())
            draw->AddText(ImVec2(at.x + 2, at.y + 1), fore_blue, fit(j.assistant, jack_width - 3).c_str());
        const std::string heard = contact_text(j);
        if (!heard.empty())
            draw->AddText(ImVec2(at.x + 2, at.y + (j.assistant.empty() ? 1 : 2)), contact ? ImU32(fore_green) : ImU32(fore_muted),
                          fit(heard, jack_width - 3).c_str());
    }
    ImGui::PopID();
    stops.push_back(Stop{AnExtension, key});
}

// The workstations of the Line, each a cabinet of jacks. This one comes
// first; the others are those the Trunk brings.
void cabinets(float width, std::vector<Stop> &stops) {
    std::vector<Cabinet> all;
    all.push_back(Cabinet{"this workstation", "", {}, 0, 0, 0, 0, 0, 0});
    for (const auto &j : jacks) {
        size_t at = 0;
        if (!j.workstation.empty()) {
            for (at = 1; at < all.size() && all[at].title != j.workstation; ++at) {}
            if (at == all.size()) all.push_back(Cabinet{j.workstation, "", {}, 0, 0, 0, 0, 0, 0});
        }
        all[at].seats.push_back(&j);
    }
    const int room = std::max(jack_width + 4, static_cast<int>(width) - 1);
    for (size_t i = 0; i < all.size(); ++i) {
        auto &c = all[i];
        const int n = static_cast<int>(c.seats.size());
        if (i > 0) c.sub = count_of(n, "Extension", "Extensions") + " · over the Trunk";
        else if (!n) c.sub = "no Extensions here yet";
        else c.sub = count_of(n, "Extension", "Extensions") + (pbx_label(live_line) ? " on its PBX" : "");
        // A jack takes three rows where the Line says more than a name.
        bool tall = false;
        for (const Jack *j : c.seats) tall = tall || !j->assistant.empty() || !contact_text(*j).empty();
        c.pitch = tall ? 4 : 2;
        const int most = std::max(1, std::min(i == 0 ? 4 : 2, (room - 4) / jack_width));
        c.columns = std::max(1, std::min(n, most));
        // A cabinet is as wide as its jacks, its name and the line under it.
        c.width = std::min(room, std::max(c.columns * jack_width + 4, std::max(cells(c.title) + 8, cells(c.sub) + 4)));
        const int shelves = n ? (n + c.columns - 1) / c.columns : 1;
        c.rows = 2 + (n ? shelves * c.pitch - 1 : 1) + 1;
    }
    // Side by side while they fit; then on a row of their own. The cabinets
    // of one row are equally tall.
    float x = 0, y = 0;
    size_t first = 0;
    int tallest = 0;
    const auto level = [&all, &first, &tallest](size_t end) {
        for (size_t k = first; k < end; ++k) all[k].rows = tallest;
    };
    for (size_t i = 0; i < all.size(); ++i) {
        auto &c = all[i];
        if (x > 0 && x + c.width > room) {
            level(i);
            x = 0;
            y += tallest + 3;
            tallest = 0;
            first = i;
        }
        c.x = x;
        c.y = y;
        x += c.width + 2;
        tallest = std::max(tallest, c.rows);
    }
    level(all.size());
    const ImVec2 start = ImGui::GetCursorScreenPos();
    for (const auto &c : all) {
        ImGui::SetCursorScreenPos(ImVec2(start.x + c.x, start.y + c.y));
        const ImVec2 inside = text_box(fit(c.title, c.width - 6).c_str(), c.rows, c.width);
        auto *draw = ImGui::GetWindowDrawList();
        draw->AddText(inside, fore_muted, fit(c.sub, c.width - 4).c_str());
        if (c.seats.empty()) draw->AddText(ImVec2(inside.x, inside.y + 2), fore_muted, fit("F8 adds the first.", c.width - 4).c_str());
        for (size_t k = 0; k < c.seats.size(); ++k) {
            const int column = static_cast<int>(k) % c.columns, shelf = static_cast<int>(k) / c.columns;
            jack_cell(*c.seats[k], ImVec2(inside.x + column * jack_width, inside.y + 2 + shelf * c.pitch), c.pitch - 1, stops);
        }
    }
    ImGui::SetCursorScreenPos(ImVec2(start.x, start.y + y + tallest + 2));
    ImGui::Dummy(ImVec2(1, 0));
}

// ---------------------------------------------------------------- the cords

struct CordColumns {
    int between, subject, floor, turns, last, route;
};

CordColumns cord_columns(int width, const std::vector<int> &rows) {
    CordColumns c{9, 0, 14, 0, 0, 0};
    bool times = false, counts = false;
    for (int i : rows) {
        const auto &call = live_calls[i];
        c.between = std::max(c.between, std::min(26, cells(call.participants)));
        // Who has the floor, or how far a broadcast has been answered.
        c.floor = std::max(c.floor, std::min(22, cells(is_broadcast(call) ? call.progress : call.floor + " ◀")));
        times = times || call.last > 0;
        counts = counts || call.turns > 0;
    }
    // The number, the names, the subject and the floor, with two cells between.
    int rest = width - 4 - c.between - 2 - 2 - c.floor - 2;
    if (times && rest >= 34) {
        c.last = 8;
        rest -= c.last + 2;
    }
    if (counts && rest >= 34) {
        c.turns = 5;
        rest -= c.turns + 2;
    }
    if (any_remote() && rest >= 34) {
        c.route = 5;
        rest -= c.route + 2;
    }
    c.subject = std::max(8, rest);
    return c;
}

void cord_row(int index, const CordColumns &c, float width, std::vector<Stop> &stops) {
    const auto &call = live_calls[index];
    const bool selected = is_chosen(ACord, call.id);
    const bool broadcast = is_broadcast(call);
    ImGui::PushID(call.id.c_str());
    if (ImGui::Selectable("##cord", selected, 0, ImVec2(std::max(1.f, width), 1))) choose(ACord, call.id);
    if (selected && reveal) ImGui::SetScrollHereY(0.5f);
    if (ImGui::IsItemHovered())
        hint(broadcast ? "Broadcast — one message to several Extensions. It stays here until each of them has answered it."
                       : "Cord — an open call between two Extensions. Enter opens it on the Board.");
    if (ImGui::IsItemVisible()) {
        const auto origin = ImGui::GetItemRectMin();
        const auto end = ImGui::GetItemRectMax();
        auto *draw = ImGui::GetWindowDrawList();
        draw->PushClipRect(origin, end, true);
        Pen pen{draw, origin};
        const std::string number = broadcast ? "◎" : call_number(index);
        pen.put(number, fore_yellow);
        pen.skip(4 - cells(number));
        const std::string between = fit(call.participants, c.between);
        pen.put(between, fore_blue);
        pen.skip(c.between - cells(between) + 2);
        const std::string subject = fit(call.subject, c.subject);
        pen.put(subject, ImGui::GetColorU32(ImGuiCol_Text));
        pen.skip(c.subject - cells(subject) + 2);
        std::string floor = broadcast ? call.progress : call.floor.empty() ? "nobody" : call.floor + " ◀";
        floor = fit(floor, c.floor);
        pen.put(floor, broadcast || call.floor.empty() ? ImU32(fore_muted) : ImU32(fore_yellow));
        pen.skip(c.floor - cells(floor) + 2);
        if (c.turns) {
            const std::string turns = call.turns > 0 ? std::to_string(call.turns) : "";
            pen.put(turns, fore_muted);
            pen.skip(c.turns - cells(turns) + 2);
        }
        if (c.last) {
            const std::string last = call.last > 0 ? span_text(std::max<long long>(0, std::time(nullptr) - call.last)) : "";
            pen.put(last, fore_muted);
            pen.skip(c.last - cells(last) + 2);
        }
        if (c.route) pen.put(route_of(call), fore_muted);
        draw->PopClipRect();
    }
    ImGui::PopID();
    stops.push_back(Stop{ACord, call.id});
}

void cords_table(float width, std::vector<Stop> &stops) {
    head("CORDS", "a cord is an open call between two Extensions · ◀ marks who has the floor", width);
    const auto rows = cords();
    if (rows.empty()) {
        Pen pen{};
        if (row(width, pen)) pen.put("No open calls on this Line.", fore_muted);
        return;
    }
    const CordColumns c = cord_columns(static_cast<int>(width), rows);
    Pen pen{};
    if (row(width, pen)) {
        pen.skip(4);
        pen.put("BETWEEN", fore_muted);
        pen.skip(c.between - 7 + 2);
        pen.put("SUBJECT", fore_muted);
        pen.skip(c.subject - 7 + 2);
        pen.put("FLOOR", fore_muted);
        pen.skip(c.floor - 5 + 2);
        if (c.turns) {
            pen.put("TURNS", fore_muted);
            pen.skip(2);
        }
        if (c.last) {
            pen.put("LAST", fore_muted);
            pen.skip(c.last - 4 + 2);
        }
        if (c.route) pen.put("ROUTE", fore_muted);
    }
    for (int i : rows) cord_row(i, c, width - 1, stops);
}

// ---------------------------------------------------------------- the Lines

std::string kind_text(const LineCard &l) {
    if (l.kind == "project") return "project Line · this workstation only";
    if (l.kind == "relay") return "project Line · attached to a relay";
    if (l.kind == "pbx") return "PBX Line · this workstation only";
    if (l.kind == "trunk") return l.paused ? "PBX Line · its Trunk is disconnected" : "PBX Line · on a Trunk to its team";
    return "PBX Line · not found on this workstation";
}

std::string extensions_text(const LineCard &l) {
    if (l.kind == "gone") return "";
    return l.extensions ? count_of(l.extensions, "Extension", "Extensions") : "no Extensions yet";
}

void lines_list(float width, std::vector<Stop> &stops) {
    head("LINES ON THIS WORKSTATION", "a Line is a named meeting place for the assistants of one project", width);
    if (line_cards.empty()) {
        Pen pen{};
        if (row(width, pen)) pen.put("No Lines yet.", fore_muted);
        return;
    }
    int name_width = 8;
    for (const auto &l : line_cards) name_width = std::max(name_width, std::min(24, cells(plain_line(l.name))));
    for (const auto &l : line_cards) {
        const bool current = l.name == live_line;
        const bool selected = is_chosen(ALine, l.name);
        ImGui::PushID(l.name.c_str());
        if (ImGui::Selectable("##line", selected, 0, ImVec2(std::max(1.f, width - 1), 1))) choose(ALine, l.name);
        if (selected && reveal) ImGui::SetScrollHereY(0.5f);
        if (ImGui::IsItemHovered())
            hint(current ? "Line — a named meeting place for assistants. This is the one on the board."
                         : "Line — a named meeting place for assistants. Enter brings this one onto the board.");
        if (ImGui::IsItemVisible()) {
            const auto origin = ImGui::GetItemRectMin();
            const auto end = ImGui::GetItemRectMax();
            auto *draw = ImGui::GetWindowDrawList();
            draw->PushClipRect(origin, end, true);
            Pen pen{draw, origin};
            pen.put(current ? "▸ " : "  ", fore_yellow);
            const std::string name = fit(plain_line(l.name), name_width);
            pen.put(name, current ? ImU32(fore_yellow) : ImGui::GetColorU32(ImGuiCol_Text));
            pen.skip(name_width - cells(name) + 3);
            const std::string kind = kind_text(l);
            pen.put(kind, l.kind == "gone" ? ImU32(fore_red) : ImU32(fore_blue));
            pen.skip(std::max(2, 40 - cells(kind)));
            const std::string count = extensions_text(l);
            pen.put(count, l.extensions ? ImGui::GetColorU32(ImGuiCol_Text) : ImU32(fore_muted));
            if (current) {
                pen.skip(std::max(2, 18 - cells(count)));
                pen.put("on the board", fore_muted);
            }
            draw->PopClipRect();
        }
        ImGui::PopID();
        stops.push_back(Stop{ALine, l.name});
    }
}

// ----------------------------------------------------------------- the card

const float fact_column = 14;

// A fact on the card: its name at the left, its value beside it, wrapped in
// its own column. A fact without a value is left out.
void fact(const char *label, const std::string &value, int width, ImU32 ink = 0) {
    if (value.empty()) return;
    const float left = ImGui::GetCursorPosX();
    const auto lines = wrap_lines(value, std::max(8, width - static_cast<int>(fact_column)));
    for (size_t i = 0; i < lines.size(); ++i) {
        if (i == 0) {
            ImGui::TextColored(fore_muted, "%s", label);
            ImGui::SameLine(left + fact_column);
        } else {
            ImGui::SetCursorPosX(left + fact_column);
        }
        ImGui::PushStyleColor(ImGuiCol_Text, ink ? ink : ImGui::GetColorU32(ImGuiCol_Text));
        ImGui::TextUnformatted(lines[i].c_str());
        ImGui::PopStyleColor();
    }
}

void section(const char *title) {
    blank();
    ImGui::TextColored(fore_blue, "%s", title);
}

void card_head(const std::string &name, ImU32 ink, const char *gloss) {
    ImGui::PushStyleColor(ImGuiCol_Text, ink);
    ImGui::TextWrapped("%s", name.c_str());
    ImGui::PopStyleColor();
    ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_muted));
    ImGui::TextWrapped("%s", gloss);
    ImGui::PopStyleColor();
    divider();
}

void said(const std::string &text) {
    ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_muted));
    ImGui::TextWrapped("%s", text.c_str());
    ImGui::PopStyleColor();
}

void extension_card(const Jack &j, int width) {
    const bool here = j.workstation.empty();
    const bool contact = j.state == "contact";
    ImGui::TextColored(contact ? static_cast<ImVec4>(fore_green) : static_cast<ImVec4>(fore_muted), "%s", lamp_of(j));
    ImGui::SameLine(0, 1);
    card_head(j.name, fore_yellow, "one assistant's seat on a Line");
    fact("Assistant", j.assistant, width);
    fact("Workstation", here ? "this one" : j.workstation, width);
    fact("Folder", j.folder, width);
    fact("Profile", j.profile.empty() ? "" : j.profile + " (a Codex profile; it has no folder of its own)", width);
    fact("Branch", j.branch, width);
    fact("Woken by", j.wake, width);
    std::string heard;
    if (contact) heard = j.contact > 0 ? span_text(std::max<long long>(0, std::time(nullptr) - j.contact)) + " ago" : "within the last 3 minutes";
    else if (j.state == "unset") heard = "never: no session was made for it yet";
    else if (j.state == "retired") heard = "retired from the Line's default views";
    else if (j.state == "quiet") heard = j.contact > 0 ? span_text(std::max<long long>(0, std::time(nullptr) - j.contact)) + " ago" : "more than 3 minutes ago";
    fact("Last contact", heard, width, contact ? ImU32(fore_green) : 0);
    if (!here) {
        blank();
        said("It works on another workstation. Its folder, its assistant and when it was last heard from are known there, not here.");
    }
    if (!j.busy.empty()) {
        section("SAYS IT IS BUSY WITH");
        ImGui::TextWrapped("%s", j.busy.c_str());
    }
    ArcNow now{};
    const bool has_arc = arc_now(j.name, now);
    if (has_arc) {
        section("NOW");
        const std::string place = now.done ? "finished" : now.station.empty() ? "not started" : now.station;
        ImGui::TextColored(now.station.empty() ? static_cast<ImVec4>(fore_muted) : static_cast<ImVec4>(fore_yellow), "%s",
                           now.station.empty() ? "○" : pulse_now() ? "◎" : "◉");
        ImGui::SameLine(0, 1);
        ImGui::TextWrapped("%s", place.c_str());
        std::string where = now.arc + " · station " + std::to_string(now.at) + " of " + std::to_string(now.total);
        if (now.at == 0 || now.done) where = now.arc + " · " + count_of(now.total, "station", "stations");
        said(where);
        if (!now.note.empty() && !now.station.empty()) said(now.note);
        if (now.age >= 6 * 3600) ImGui::TextColored(now.age >= 24 * 3600 ? fore_red : fore_yellow, "said %s ago", span_text(now.age).c_str());
    }
    const auto plugs = cords_of(j.name);
    if (!plugs.empty()) {
        section("CORDS");
        for (int i : plugs) {
            std::string from, to;
            const auto &call = live_calls[i];
            call_sides(call, from, to);
            std::string text = call_number(i) + " with " + (from == j.name ? to : from);
            text += call.floor.empty() ? "" : call.floor == j.name ? " · its turn" : " · floor " + call.floor;
            ImGui::TextWrapped("%s", text.c_str());
        }
    }
    blank();
    // The buttons stand in rows; one that does not fit begins the next row.
    float used = 0;
    const auto button = [&used, width](const std::string &label, const char *gloss) {
        const float need = static_cast<float>(cells(label) + 4);
        if (used > 0 && used + 2 + need <= width) {
            ImGui::SameLine(0, 2);
            used += 2 + need;
        } else {
            used = need;
        }
        const bool pressed = ImGui::Button(label.c_str());
        if (ImGui::IsItemHovered()) hint(gloss);
        return pressed;
    };
    if (has_arc && button("Roadmap", "Roadmap — the arc this Extension posted. Esc brings you back to the Board, F3 here.")) open_roadmap(j.name);
    if (!plugs.empty() &&
        button("Open call " + call_number(plugs.front()), "Call — a conversation between two Extensions. This opens it on the Board."))
        open_call(plugs.front());
    if (here && pbx_label(live_line) && j.launch &&
        button("Launch…", "Launch — starts this Extension's assistant in this terminal, in place of the board. You review it first."))
        open_launch(j.name);
    if (here && !pbx_label(live_line)) {
        if (button("Settings…", "Settings — where this Extension's instructions are kept, and whether its local files show in Git."))
            open_extension_settings(j.name);
        if (button("Remove…", "Remove — takes this Extension off the Line. Its folder, its branch and its calls stay. You review it first."))
            open_remove_extension(j.name);
    }
}

void cord_card(int index, int width) {
    const auto &call = live_calls[index];
    const bool broadcast = is_broadcast(call);
    ImGui::TextColored(fore_yellow, "%s", broadcast ? "◎" : call_number(index).c_str());
    ImGui::SameLine(0, 1);
    card_head(call.subject, ImGui::GetColorU32(ImGuiCol_Text),
              broadcast ? "one message to several Extensions" : "an open call between two Extensions");
    fact(broadcast ? "From" : "Between", call.participants, width, fore_blue);
    if (broadcast) {
        fact("Kind", call.route.substr(std::strlen("Broadcast · ")), width);
        fact("Answers", call.progress, width);
    } else {
        std::string floor = "nobody: neither side owes a turn";
        if (!call.floor.empty()) floor = call.floor + " owes the next turn";
        fact("Floor", floor, width, call.floor.empty() ? 0 : ImU32(fore_yellow));
        fact("State", call.status, width);
        fact("Turns", call.turns > 0 ? std::to_string(call.turns) : "", width);
        fact("Route", route_of(call) == "Trunk" ? "over the Trunk, to another workstation" : route_of(call) == "here" ? "between Extensions on this workstation" : "", width);
    }
    fact("Last entry", call.last > 0 ? span_text(std::max<long long>(0, std::time(nullptr) - call.last)) + " ago" : "", width);
    blank();
    if (ImGui::Button("Open on the Board")) open_call(index);
    if (ImGui::IsItemHovered()) hint("Opens this conversation on the Board, where you can read it and add a note as operator.");
}

void line_card(const LineCard &l, int width) {
    const bool current = l.name == live_line;
    card_head(plain_line(l.name), fore_yellow, "a named meeting place for assistants");
    std::string kept, reach;
    if (l.kind == "project" || l.kind == "relay") {
        kept = "a project Line: its assistants are set up in checkouts of a repository, and its calls are kept in Yip's folder";
        reach = l.kind == "relay" ? "attached to a relay, which other workstations share" : "this workstation only";
    } else if (l.kind == "gone") {
        kept = "a PBX Line that this workstation's PBX no longer lists";
    } else {
        kept = "hosted by this workstation's PBX";
        reach = l.kind == "trunk" ? (l.paused ? "on a Trunk that is disconnected for now" : "on a Trunk to its team's Central Office") : "this workstation only: it has no Trunk";
    }
    fact("Kind", kept, width);
    fact("Reach", reach, width);
    fact("Extensions", extensions_text(l), width);
    if (current) {
        int open = 0;
        for (int i : cords()) open += is_broadcast(live_calls[i]) ? 0 : 1;
        fact("Open calls", open ? std::to_string(open) : "none", width);
    }
    blank();
    if (current) {
        said("This Line is on the board.");
    } else if (l.kind != "gone") {
        if (ImGui::Button("Bring it onto the board")) switch_line(l.name);
        if (ImGui::IsItemHovered()) hint("Shows this Line's calls, Extensions and arcs in every room. Nothing on the Line changes.");
    }
}

void card(int width) {
    if (chosen.kind == AnExtension) {
        if (const Jack *j = jack_of(chosen.key)) extension_card(*j, width);
    } else if (chosen.kind == ACord) {
        const int index = call_of(chosen.key);
        if (index >= 0) cord_card(index, width);
    } else if (chosen.kind == ALine) {
        if (const LineCard *l = line_of(chosen.key)) line_card(*l, width);
    } else {
        ImGui::TextColored(fore_muted, "%s", "Nothing selected.");
    }
}

const char *card_title() {
    return chosen.kind == ACord ? "Cord" : chosen.kind == ALine ? "Line" : "Extension";
}

// Whether the Line on the board can be brought onto a Trunk from here.
bool trunk_offered() {
    const LineCard *l = line_of(live_line);
    return l && l->kind != "trunk" && l->kind != "gone";
}

void act_on_chosen() {
    if (chosen.kind == ACord) {
        open_call(call_of(chosen.key));
    } else if (chosen.kind == ALine) {
        const LineCard *l = line_of(chosen.key);
        if (l && l->kind != "gone" && l->name != live_line) switch_line(l->name);
    } else if (chosen.kind == AnExtension) {
        const Jack *j = jack_of(chosen.key);
        if (j && has_roadmap(j->name)) open_roadmap(j->name);
    }
}

void take_keys(const std::vector<Stop> &stops) {
    if (keys.empty()) return;
    int at = -1;
    for (size_t i = 0; i < stops.size(); ++i)
        if (stops[i].kind == chosen.kind && stops[i].key == chosen.key) at = static_cast<int>(i);
    for (int key : keys) {
        const int n = static_cast<int>(stops.size());
        if ((key == 261 || key == 262) && n) {
            at = at < 0 ? 0 : std::max(0, std::min(n - 1, at + (key == 262 ? 1 : -1)));
            choose(stops[at].kind, stops[at].key);
        } else if (key == 13) {
            act_on_chosen();
        } else if (key == 'n') {
            open_create_line();
        } else if (key == 't' && trunk_offered()) {
            open_trunk();
        }
    }
    keys.clear();
}

} // namespace

void draw_exchange_room(int width, int top, int height) {
    seed();
    // Side by side on a wide terminal, stacked on a narrow one. A very low
    // one keeps the room and leaves the card out.
    const bool side = width >= 108;
    const int card_w = side ? std::max(40, std::min(48, width / 3)) : width - 1;
    const int card_h = side ? height : height >= 24 ? std::max(10, height * 2 / 5) : 0;
    const ImVec2 main_pos(0, top), main_size(side ? width - 1 - card_w : width - 1, side ? height : height - card_h);
    std::vector<Stop> stops;
    const std::string title = "Exchange · " + plain_line(live_line);
    if (begin_room_pane(" Exchange", title.c_str(), main_pos, main_size)) {
        const auto origin = ImGui::GetWindowPos();
        const float inner = main_size.x - 5;
        const bool footer = main_size.y >= 12;
        if (begin_body("##exchange", ImVec2(origin.x + 4, origin.y + 2), ImVec2(inner, std::max(1.f, main_size.y - 3 - (footer ? 2 : 0))))) {
            const float span = inner - 2;
            if (!live_error.empty()) {
                ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_red));
                ImGui::PushTextWrapPos(span);
                ImGui::TextWrapped("%s", live_error.c_str());
                ImGui::PopTextWrapPos();
                ImGui::PopStyleColor();
                blank();
            }
            const LineCard *line = line_of(live_line);
            head("WORKSTATIONS", line && (line->kind == "trunk" || line->kind == "relay")
                                     ? "each cabinet is a workstation of this Line · each jack an Extension on it"
                                     : "this Line is on one workstation · each jack is an Extension on it",
                 span);
            blank();
            cabinets(span, stops);
            blank();
            {
                Pen pen{};
                if (row(span, pen)) {
                    pen.put("◉", fore_green);
                    pen.put(" in contact in the last 3 minutes   ", fore_muted);
                    pen.put("○", fore_muted);
                    pen.put(" quiet   ", fore_muted);
                    pen.put("◌", fore_muted);
                    pen.put(" no session yet   ", fore_muted);
                    pen.put("①②", fore_yellow);
                    pen.put(" the cords in a jack", fore_muted);
                }
            }
            blank();
            cords_table(span, stops);
            blank();
            rule(span);
            lines_list(span, stops);
            blank();
        }
        end_body();
        if (footer) {
            const float y = origin.y + main_size.y - 2;
            ImGui::SetCursorScreenPos(ImVec2(origin.x + 3, y));
            if (ImGui::Button("+ Add Extension  F8")) open_add_extension();
            if (ImGui::IsItemHovered()) hint("Extension — one assistant's seat on a Line. This adds one to the Line on the board.");
            ImGui::SameLine(0, 2);
            if (ImGui::Button("+ New Line  n")) open_create_line();
            if (ImGui::IsItemHovered()) hint("Line — a named meeting place for the assistants of one project. This makes a new one.");
            if (trunk_offered()) {
                ImGui::SameLine(0, 2);
                if (ImGui::Button("Bring this Line onto a Trunk…  t")) open_trunk();
                if (ImGui::IsItemHovered())
                    hint("Trunk — the link from this workstation to a team's Central Office, so other workstations can join this Line.");
            }
        }
    }
    end_room_pane();
    if (card_h) {
        const ImVec2 card_pos(side ? width - 1 - card_w : 0, side ? top : top + height - card_h);
        if (begin_room_pane(" Selected", card_title(), card_pos, ImVec2(card_w, card_h))) {
            const auto origin = ImGui::GetWindowPos();
            if (begin_body("##card", ImVec2(origin.x + 4, origin.y + 2), ImVec2(card_w - 5.f, std::max(1.f, card_h - 3.f)))) {
                ImGui::PushTextWrapPos(card_w - 7.f);
                card(card_w - 8);
                ImGui::PopTextWrapPos();
            }
            end_body();
        }
        end_room_pane();
    }
    take_keys(stops);
    reveal = false;
}

bool exchange_key(int code, unsigned int rune) {
    const auto &g = *ImGui::GetCurrentContext();
    if (room != RoomExchange || g.OpenPopupStack.Size) return false;
    // A dialog over the room keeps the keyboard.
    if (g.NavWindow && g.NavWindow->RootWindow != ImGui::FindWindowByName(" Exchange") &&
        g.NavWindow->RootWindow != ImGui::FindWindowByName(" Selected"))
        return false;
    if (code == 261 || code == 262 || code == 13) {
        keys.push_back(code);
        return true;
    }
    if (rune == 'n' || rune == 't') {
        keys.push_back(static_cast<int>(rune));
        return true;
    }
    return false;
}

} // namespace sb

using namespace sb;

extern "C" void board_exchange_begin(void) {
    incoming_jacks.clear();
    incoming_lines.clear();
}
extern "C" void board_jack(const char *name, const char *workstation, const char *assistant, const char *wake, const char *folder,
                           const char *profile, const char *branch, const char *busy, const char *state, long long contact, int launch) {
    incoming_jacks.push_back({name, workstation, assistant, wake, folder, profile, branch, busy, state, contact, launch != 0});
}
extern "C" void board_line_card(const char *name, const char *kind, int extensions, int paused) {
    incoming_lines.push_back({name, kind, extensions, paused != 0});
}
extern "C" void board_exchange_end(void) {
    jacks.swap(incoming_jacks);
    line_cards.swap(incoming_lines);
    incoming_jacks.clear();
    incoming_lines.clear();
}
