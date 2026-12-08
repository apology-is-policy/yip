// The Exchange room: the Extensions of the Line on the board as jacks in the
// cabinet of the workstation they work on, its open calls as numbered cords,
// and the Lines kept on this workstation. Whatever is selected has its card
// at the right, with the things that can be done to it.

#include "ui.h"

#include <algorithm>
#include <cstring>
#include <ctime>
#include <functional>

namespace sb {

namespace {

struct Jack {
    // actor is its name on the Trunk of a project Line, where that is
    // another one. The calls and the arcs of such a Line use it.
    std::string name, actor, workstation, assistant, wake, folder, profile, branch, busy, state;
    long long contact;
    bool launch;
};
struct LineCard {
    std::string name, kind;
    int extensions;
    bool paused;
};
// A Bay of this workstation, or a shared machine of a project Line.
struct Claim {
    std::string owner, state;
};
struct Bay {
    std::string name, state, holder, reason;
    long long expires;
    std::vector<Claim> queue;
};
// A file in an Extension's folder that carries something of Yip's.
struct KeptFile {
    std::string name, what, git;
};
// The Central Office the Line reaches other workstations through: where it
// is, and the newest entry of the Line that this workstation has verified.
struct Office {
    std::string address;
    long long entry;
};
std::vector<Jack> jacks, incoming_jacks;
std::vector<LineCard> line_cards, incoming_lines;
std::vector<Bay> bays, incoming_bays;
std::vector<KeptFile> kept, incoming_kept;
std::string kept_for, incoming_kept_for;
Office office{"", 0}, incoming_office{"", 0};
// Whether the card is on screen: only then is a folder read for it.
bool card_shown = false;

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

// The name the Line's calls and arcs know an Extension by.
const std::string &line_name(const Jack &j) { return j.actor.empty() ? j.name : j.actor; }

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
        if (line_name(j) == name) return !j.workstation.empty();
    return false;
}

bool known_name(const std::string &name) {
    for (const auto &j : jacks)
        if (line_name(j) == name) return true;
    return false;
}

// Whether an Extension of this workstation holds a Bay now.
bool holds_any(const Jack &j) {
    if (!j.workstation.empty()) return false;
    for (const auto &b : bays)
        if (b.holder == j.name && (b.state == "held" || b.state == "expired")) return true;
    return false;
}

// Bays are the PBX's word; a project Line calls its own shared machines.
const char *bay_word() { return pbx_label(live_line) ? "Bay" : "machine"; }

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

// Whether the keys of the room reach it: not under a menu or a list, and not
// while a dialog or the phrase book has the keyboard.
bool has_keys() {
    const auto &g = *ImGui::GetCurrentContext();
    if (room != RoomExchange || g.OpenPopupStack.Size) return false;
    return !g.NavWindow || g.NavWindow->RootWindow == ImGui::FindWindowByName(" Exchange") ||
           g.NavWindow->RootWindow == ImGui::FindWindowByName(" Selected");
}

// Whether the keys made the selection. Then it is pointed at as the thing
// under the pointer is, for as long as the room has the keyboard.
bool by_keys = false;
bool keyed() { return by_keys && has_keys(); }
// The Line the selection was made on.
std::string chosen_on;

void choose(Kind kind, const std::string &key) {
    chosen = Stop{kind, key};
    reveal = true;
    by_keys = false;
}

// The card follows something that exists. When what it showed has gone, it
// moves to the first Extension here, or to the Line on the board.
void seed() {
    // On another Line an Extension of the same name is another one: nobody
    // selected it there.
    if (chosen_on != live_line) by_keys = false;
    chosen_on = live_line;
    const bool there = (chosen.kind == AnExtension && jack_of(chosen.key)) || (chosen.kind == ACord && call_of(chosen.key) >= 0) ||
                       (chosen.kind == ALine && line_of(chosen.key));
    if (there) return;
    // What the card moves to was not selected by anyone.
    by_keys = false;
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
    if (selected && keyed())
        hint_selected(has_roadmap(line_name(j)) ? "Extension — one assistant's seat on a Line. Enter opens the roadmap it posted."
                      : j.workstation.empty()   ? "Extension — one assistant's seat on a Line. Its card says where it works and what it is in."
                                                : "Extension — one assistant's seat on a Line. This one works on another workstation.");
    if (ImGui::IsItemVisible()) {
        auto *draw = ImGui::GetWindowDrawList();
        const bool contact = j.state == "contact";
        const bool faded = j.state == "unset" || j.state == "retired";
        Pen pen{draw, at};
        pen.put(lamp_of(j), contact ? ImU32(fore_green) : ImU32(fore_muted));
        pen.skip(1);
        std::string plugs;
        for (int i : cords_of(line_name(j))) plugs += call_number(i);
        const bool holds = holds_any(j);
        const int name_room = jack_width - 3 - (plugs.empty() ? 0 : cells(plugs) + 1) - (holds ? 2 : 0);
        const std::string name = fit(j.name, std::max(3, name_room));
        if (faded) pen.put(name, fore_muted);
        else put_name(pen, name, cells(name), contact);
        if (!plugs.empty()) {
            pen.skip(1);
            pen.put(plugs, fore_yellow);
        }
        if (holds) {
            pen.skip(1);
            pen.put("◆", fore_violet);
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

// The Trunk above the cabinets of a Line that reaches other workstations: a
// bar with a drop to each cabinet.
struct Link {
    bool shown, up;
};

// One bar above one row of cabinets. Where the cabinets take more rows than
// one, the bar goes on above the next row, and ⋯ marks where it does. A
// light runs along a link that is up.
void link_bar(ImDrawList *draw, ImVec2 at, int length, const Link &link, bool first, bool more, const std::vector<int> &drops) {
    const ImU32 ink = link.up ? ImU32(fore_blue) : ImU32(fore_yellow);
    const std::string lead = first ? "TRUNK" : "⋯";
    draw->AddText(at, first ? ImU32(fore_blue) : ImU32(fore_muted), lead.c_str());
    const int from = cells(lead) + 1;
    const int to = length - (more ? 2 : 0);
    const int light = link.up && motion() ? static_cast<int>(ImGui::GetTime() * 30) % (to - from + 40) : -1;
    for (int x = from; x < to; ++x) {
        const bool drop = std::find(drops.begin(), drops.end(), x) != drops.end();
        const bool lit = light >= 0 && x - from <= light && x - from > light - 3;
        draw->AddText(ImVec2(at.x + x, at.y), lit ? ImU32(fore_bright) : ink, drop ? (link.up ? "╤" : "┬") : (link.up ? "═" : "╌"));
        if (drop) draw->AddText(ImVec2(at.x + x, at.y + 1), ink, "│");
    }
    if (more) draw->AddText(ImVec2(at.x + to + 1, at.y), fore_muted, "⋯");
}

// The workstations of the Line, each a cabinet of jacks. This one comes
// first; the others are those the Trunk brings.
void cabinets(float width, std::vector<Stop> &stops, const Link &link) {
    // The bar and its drops take two rows above each row of cabinets, and a
    // drop takes room in the top of a cabinet, after its name.
    const int lift = link.shown ? 2 : 0, notch = link.shown ? 3 : 0;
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
        if (i > 0) c.sub = count_of(n, "Extension", "Extensions");
        else if (!n) c.sub = live_error.empty() ? "no Extensions here yet" : "not read: see the message above";
        else c.sub = count_of(n, "Extension", "Extensions") + (pbx_label(live_line) ? " on its PBX" : "");
        // A jack is as tall as what the Line says of it: its name, its
        // assistant, when it was heard from. A shelf is as tall as its
        // tallest jack, with a row between shelves.
        int tallest_jack = 1;
        for (const Jack *j : c.seats)
            tallest_jack = std::max(tallest_jack, 1 + (j->assistant.empty() ? 0 : 1) + (contact_text(*j).empty() ? 0 : 1));
        c.pitch = tallest_jack + 1;
        const int most = std::max(1, std::min(i == 0 ? 4 : 2, (room - 4) / jack_width));
        c.columns = std::max(1, std::min(n, most));
        // A cabinet is as wide as its jacks, its name and the line under it.
        c.width = std::min(room, std::max(c.columns * jack_width + 4, std::max(cells(c.title) + 8 + notch, cells(c.sub) + 4)));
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
            y += lift + tallest + 3;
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
    auto *draw = ImGui::GetWindowDrawList();
    // A drop meets its cabinet four cells before the corner.
    const auto drop_of = [](const Cabinet &c) { return static_cast<int>(c.x) + c.width - 4; };
    for (size_t i = 0; link.shown && i < all.size();) {
        size_t end = i;
        std::vector<int> drops;
        for (; end < all.size() && all[end].y == all[i].y; ++end) drops.push_back(drop_of(all[end]));
        link_bar(draw, ImVec2(start.x, start.y + all[i].y), room, link, i == 0, end < all.size(), drops);
        i = end;
    }
    for (const auto &c : all) {
        const ImVec2 corner(start.x + c.x, start.y + c.y + lift);
        ImGui::SetCursorScreenPos(corner);
        const ImVec2 inside = text_box(fit(c.title, c.width - 6 - notch).c_str(), c.rows, c.width);
        if (link.shown) draw->AddText(ImVec2(start.x + drop_of(c), corner.y), link.up ? ImU32(fore_blue) : ImU32(fore_yellow), "┴");
        draw->AddText(inside, fore_muted, fit(c.sub, c.width - 4).c_str());
        if (c.seats.empty() && live_error.empty())
            draw->AddText(ImVec2(inside.x, inside.y + 2), fore_muted, fit("F8 adds the first.", c.width - 4).c_str());
        for (size_t k = 0; k < c.seats.size(); ++k) {
            const int column = static_cast<int>(k) % c.columns, shelf = static_cast<int>(k) / c.columns;
            jack_cell(*c.seats[k], ImVec2(inside.x + column * jack_width, inside.y + 2 + shelf * c.pitch), c.pitch - 1, stops);
        }
    }
    ImGui::SetCursorScreenPos(ImVec2(start.x, start.y + y + lift + tallest + 2));
    ImGui::Dummy(ImVec2(1, 0));
}

// The Central Office a Line reaches other workstations through: where it is,
// and what this workstation knows of the Trunk to it.
void office_rows(float width) {
    const bool up = trunk_lamp == "on";
    Pen pen{};
    const bool seen = row(width, pen);
    if (ImGui::IsItemHovered())
        hint("Central Office — the server a team shares. The Trunk links this workstation to it, and calls to other workstations travel over it.");
    if (seen) {
        const char *title = "CENTRAL OFFICE";
        std::string state = (up ? "✓ " : "! ") + (trunk_text.empty() ? std::string("not connected") : trunk_text);
        if (up && office.entry > 0) state += " · verified to entry " + std::to_string(office.entry);
        const int span = static_cast<int>(width) - 1;
        state = fit(state, std::max(8, span - cells(title) - 12));
        const ImVec2 origin = pen.at;
        pen.put(title, fore_blue);
        pen.skip(2);
        const std::string address = office.address.empty() ? "address not known here" : office.address;
        pen.put(fit(address, std::max(4, span - cells(title) - 2 - cells(state) - 2)), office.address.empty() ? ImU32(fore_muted) : ImGui::GetColorU32(ImGuiCol_Text));
        pen.draw->AddText(ImVec2(origin.x + span - cells(state), origin.y), up ? ImU32(fore_green) : ImU32(fore_yellow), state.c_str());
    }
    if (row(width, pen))
        pen.put(fit("the server this team shares · each cabinet below is a workstation it links, each jack an Extension", static_cast<int>(width) - 1),
                fore_muted);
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
    const char *const cord_gloss = broadcast ? "Broadcast — one message to several Extensions. It stays here until each of them has answered it."
                                             : "Cord — an open call between two Extensions. Enter opens it on the Board.";
    if (ImGui::IsItemHovered()) hint(cord_gloss);
    if (selected && keyed()) hint_selected(cord_gloss);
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
        if (row(width, pen)) pen.put(live_error.empty() ? "No open calls on this Line." : "Not read: see the message above.", fore_muted);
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
    if (l.kind == "relay") return "project Line · on a Trunk to its team";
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
        const char *const line_gloss = current            ? "Line — a named meeting place for assistants. This is the one on the board."
                                       : l.kind == "gone" ? "Line — a named meeting place for assistants. This workstation's PBX no longer lists this one."
                                                          : "Line — a named meeting place for assistants. Enter brings this one onto the board.";
        if (ImGui::IsItemHovered()) hint(line_gloss);
        if (selected && keyed()) hint_selected(line_gloss);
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

// What an Extension of this workstation holds, and what it waits for.
void holds_sections(const Jack &j) {
    bool any = false;
    for (const auto &b : bays) {
        if (b.holder != j.name || (b.state != "held" && b.state != "expired")) continue;
        if (!any) section("HOLDS");
        any = true;
        std::string text = "◆ " + b.name;
        const long long left = b.expires - static_cast<long long>(std::time(nullptr));
        if (b.expires > 0) text += left > 0 ? " · " + span_text(left) + " left" : " · its lease ran out " + span_text(-left) + " ago";
        ImGui::PushStyleColor(ImGuiCol_Text, b.state == "expired" || (b.expires > 0 && left <= 0) ? static_cast<ImVec4>(fore_red) : static_cast<ImVec4>(fore_violet));
        ImGui::TextWrapped("%s", text.c_str());
        ImGui::PopStyleColor();
        if (ImGui::IsItemHovered())
            hint(pbx_label(live_line) ? "Bay — a machine of this workstation that one Extension works on at a time. It holds one by a lease that runs out."
                                      : "Shared machine — one Extension works on it at a time. It holds one by a lease that runs out.");
        if (!b.reason.empty()) said(b.reason);
    }
    any = false;
    for (const auto &b : bays) {
        for (size_t k = 0; k < b.queue.size(); ++k) {
            if (b.queue[k].owner != j.name) continue;
            if (!any) section("WAITS FOR");
            any = true;
            std::string text = "◇ " + b.name + " · ";
            text += b.queue[k].state == "offered" ? "offered: it can claim it now" : "place " + std::to_string(k + 1) + " in the queue";
            if (!b.holder.empty() && b.queue[k].state != "offered") text += " · held by " + b.holder;
            ImGui::TextWrapped("%s", text.c_str());
        }
    }
}

// The files in the folder that carry something of Yip's, and what Git makes
// of them. One sentence where Git treats them all alike.
void kept_section() {
    section("WHAT YIP KEEPS IN ITS FOLDER");
    if (kept.empty()) {
        said("Yip's mark is in none of the files it writes into a folder.");
        return;
    }
    bool alike = true;
    for (const auto &f : kept) alike = alike && f.git == kept.front().git;
    const auto about = [](const std::string &git) {
        return git == "hidden" ? "hidden from Git" : git == "tracked" ? "in the repository" : git == "shown" ? "Git lists it as untracked" : "";
    };
    for (const auto &f : kept) {
        ImGui::TextWrapped("%s", f.name.c_str());
        std::string what = "  " + f.what;
        if (!alike && *about(f.git)) what += std::string(" · ") + about(f.git);
        said(what);
    }
    const std::string &git = kept.front().git;
    if (!alike || git.empty()) return;
    const size_t n = kept.size();
    const std::string all = n == 1 ? "It" : n == 2 ? "Both" : "All " + std::to_string(n);
    const std::string them = n == 1 ? "it" : n == 2 ? "both" : "all " + std::to_string(n);
    const char *are = n == 1 ? " is " : " are ";
    std::string sentence;
    if (git == "hidden") sentence = all + are + "hidden from Git.";
    else if (git == "tracked") sentence = all + are + "in the repository.";
    else sentence = "Git lists " + them + " as untracked.";
    ImGui::PushStyleColor(ImGuiCol_Text, git == "shown" ? static_cast<ImVec4>(fore_yellow) : static_cast<ImVec4>(fore_green));
    ImGui::TextWrapped("%s", sentence.c_str());
    ImGui::PopStyleColor();
}

void extension_card(const Jack &j, int width) {
    const bool here = j.workstation.empty();
    const bool contact = j.state == "contact";
    ImGui::TextColored(contact ? static_cast<ImVec4>(fore_green) : static_cast<ImVec4>(fore_muted), "%s", lamp_of(j));
    ImGui::SameLine(0, 1);
    card_head(j.name, fore_yellow, "one assistant's seat on a Line");
    fact("Assistant", j.assistant, width);
    fact("On the Trunk", j.actor.empty() ? "" : "as " + j.actor, width);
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
    const std::string &known_as = line_name(j);
    ArcNow now{};
    const bool has_arc = arc_now(known_as, now);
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
    if (here) holds_sections(j);
    const auto plugs = cords_of(known_as);
    if (!plugs.empty()) {
        section("CORDS");
        for (int i : plugs) {
            std::string from, to;
            const auto &call = live_calls[i];
            call_sides(call, from, to);
            std::string text = call_number(i) + " with " + (from == known_as ? to : from);
            text += call.floor.empty() ? "" : call.floor == known_as ? " · its turn" : " · floor " + call.floor;
            ImGui::TextWrapped("%s", text.c_str());
        }
    }
    if (here && !j.folder.empty() && kept_for == j.name) kept_section();
}

// What a card offers to do. The buttons stand under the card and outside its
// scroll, so that a long card does not take them off the screen.
struct Deed {
    std::string label;
    const char *gloss;
    std::function<void()> act;
};

void extension_deeds(const Jack &j, std::vector<Deed> &deeds) {
    const bool here = j.workstation.empty();
    const std::string name = j.name, known_as = line_name(j);
    ArcNow now{};
    if (arc_now(known_as, now))
        deeds.push_back({"Roadmap", "Roadmap — the arc this Extension posted. Esc brings you back to the Board, F3 here.",
                         [known_as] { open_roadmap(known_as); }});
    const auto plugs = cords_of(known_as);
    if (!plugs.empty()) {
        const int first = plugs.front();
        deeds.push_back({"Open call " + call_number(first), "Call — a conversation between two Extensions. This opens it on the Board.",
                         [first] { open_call(first); }});
    }
    if (here && pbx_label(live_line) && j.launch)
        deeds.push_back({"Launch…", "Launch — starts this Extension's assistant in this terminal, in place of the board. You review it first.",
                         [name] { open_launch(name); }});
    if (here && !pbx_label(live_line)) {
        deeds.push_back({"Settings…", "Settings — where this Extension's instructions are kept, and whether its local files show in Git.",
                         [name] { open_extension_settings(name); }});
        deeds.push_back({"Remove…", "Remove — takes this Extension off the Line. Its folder, its branch and its calls stay. You review it first.",
                         [name] { open_remove_extension(name); }});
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
        const std::string route = route_of(call);
        fact("Route", route == "Trunk" ? "over the Trunk, to another workstation" : route == "here" ? "between Extensions on this workstation" : "", width);
    }
    fact("Last entry", call.last > 0 ? span_text(std::max<long long>(0, std::time(nullptr) - call.last)) + " ago" : "", width);
}

void line_card(const LineCard &l, int width) {
    const bool current = l.name == live_line;
    card_head(plain_line(l.name), fore_yellow, "a named meeting place for assistants");
    std::string kept, reach;
    if (l.kind == "project" || l.kind == "relay") {
        kept = "a project Line: its assistants are set up in checkouts of a repository, and its calls are kept in Yip's folder";
        reach = l.kind == "relay" ? "on a Trunk to its team's Central Office" : "this workstation only";
    } else if (l.kind == "gone") {
        kept = "a PBX Line that this workstation's PBX no longer lists";
    } else {
        kept = "hosted by this workstation's PBX";
        reach = l.kind == "trunk" ? (l.paused ? "on a Trunk that is disconnected for now" : "on a Trunk to its team's Central Office") : "this workstation only: it has no Trunk";
    }
    fact("Kind", kept, width);
    fact("Reach", reach, width);
    fact("Extensions", extensions_text(l), width);
    if (current && live_error.empty()) {
        int open = 0;
        for (int i : cords()) open += is_broadcast(live_calls[i]) ? 0 : 1;
        fact("Open calls", open ? std::to_string(open) : "none", width);
    }
    if (current) {
        blank();
        said("This Line is on the board.");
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

std::vector<Deed> card_deeds() {
    std::vector<Deed> deeds;
    if (chosen.kind == AnExtension) {
        if (const Jack *j = jack_of(chosen.key)) extension_deeds(*j, deeds);
    } else if (chosen.kind == ACord) {
        const int index = call_of(chosen.key);
        if (index >= 0)
            deeds.push_back({"Open on the Board", "Opens this conversation on the Board, where you can read it and add a note as operator.",
                             [index] { open_call(index); }});
    } else if (chosen.kind == ALine) {
        const LineCard *l = line_of(chosen.key);
        if (l && l->name != live_line && l->kind != "gone") {
            const std::string name = l->name;
            deeds.push_back({"Bring it onto the board", "Shows this Line's calls, Extensions and arcs in every room. Nothing on the Line changes.",
                             [name] { switch_line(name); }});
        }
    }
    return deeds;
}

// The buttons stand in rows; one that does not fit begins the next row.
// Without a place to draw at, this only counts the rows.
int deed_rows(const std::vector<Deed> &deeds, int width, const ImVec2 *at = nullptr) {
    float used = 0;
    int rows = 0;
    const Deed *pressed = nullptr;
    for (const auto &d : deeds) {
        const float need = static_cast<float>(cells(d.label) + 4);
        const bool beside = used > 0 && used + 2 + need <= width;
        used = beside ? used + 2 + need : need;
        if (!beside) ++rows;
        if (!at) continue;
        if (beside) ImGui::SameLine(0, 2);
        else ImGui::SetCursorScreenPos(ImVec2(at->x, at->y + rows - 1));
        if (ImGui::Button(d.label.c_str())) pressed = &d;
        if (ImGui::IsItemHovered()) hint(d.gloss);
    }
    if (pressed) pressed->act();
    return rows;
}

const char *card_title() {
    return chosen.kind == ACord ? "Cord" : chosen.kind == ALine ? "Line" : "Extension";
}

// Whether the Line on the board can be brought onto a Trunk from here.
bool trunk_offered() {
    const LineCard *l = line_of(live_line);
    return l && (l->kind == "project" || l->kind == "pbx");
}

void act_on_chosen() {
    if (chosen.kind == ACord) {
        open_call(call_of(chosen.key));
    } else if (chosen.kind == ALine) {
        const LineCard *l = line_of(chosen.key);
        if (l && l->kind != "gone" && l->name != live_line) switch_line(l->name);
    } else if (chosen.kind == AnExtension) {
        const Jack *j = jack_of(chosen.key);
        if (j && has_roadmap(line_name(*j))) open_roadmap(line_name(*j));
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
            by_keys = true;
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

std::vector<Station> line_stations() {
    std::vector<Station> all;
    all.push_back(Station{"", {}});
    for (const auto &j : jacks) {
        size_t at = 0;
        if (!j.workstation.empty()) {
            for (at = 1; at < all.size() && all[at].name != j.workstation; ++at) {}
            if (at == all.size()) all.push_back(Station{j.workstation, {}});
        }
        // An Extension the Trunk knows by another name is listed with both.
        all[at].extensions.push_back(j.actor.empty() || j.actor == j.name ? j.name : j.name + " (as " + j.actor + ")");
    }
    return all;
}

bool extension_unstarted(const std::string &name) {
    for (const auto &j : jacks)
        if (j.workstation.empty() && j.name == name) return j.state == "unset";
    return true;
}

void line_office(std::string &address, long long &entry) {
    address = office.address;
    entry = office.entry;
}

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
            // A PBX Line on a Trunk, or a project Line that was brought onto one.
            const bool linked = line && (line->kind == "trunk" || line->kind == "relay");
            if (linked) office_rows(span);
            else head("WORKSTATIONS", "this Line is on one workstation · each jack is an Extension on it", span);
            blank();
            cabinets(span, stops, Link{linked, trunk_lamp == "on"});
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
                    pen.put(" its cords", fore_muted);
                    const std::string holds = std::string(" holds a ") + bay_word();
                    if (!bays.empty() && pen.at.x - ImGui::GetItemRectMin().x + 4 + cells(holds) < span) {
                        pen.put("   ◆", fore_violet);
                        pen.put(holds, fore_muted);
                    }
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
            // A button the row has no width for is left out, so that the
            // frame cuts none. Its key and the menu lead there all the same.
            // The row ends two cells before the frame, as it begins two after it.
            const float end = origin.x + main_size.x - 4;
            const auto fits = [&](const char *label) { return ImGui::GetCursorScreenPos().x + cells(label) + 4 <= end; };
            ImGui::SameLine(0, 2);
            const bool second = fits("+ New Line  n");
            if (second) {
                if (ImGui::Button("+ New Line  n")) open_create_line();
                if (ImGui::IsItemHovered()) hint("Line — a named meeting place for the assistants of one project. This makes a new one.");
                ImGui::SameLine(0, 2);
            }
            // At the right end, where the row has the width: every command
            // for Lines and Extensions.
            const float right = end - (cells(advanced_label) + 4);
            // The third button says Trunk where its whole name would leave
            // no width for that link, and the hint line says the rest.
            const char *const whole = "Bring this Line onto a Trunk…  t";
            const char *const trunk = ImGui::GetCursorScreenPos().x + cells(whole) + 4 + 2 <= right ? whole : "Trunk…  t";
            if (second && trunk_offered() && fits(trunk)) {
                if (ImGui::Button(trunk)) open_trunk();
                if (ImGui::IsItemHovered())
                    hint("Trunk — the link from this workstation to a team's Central Office, so other workstations can join this Line.");
                ImGui::SameLine(0, 2);
            }
            if (ImGui::GetCursorScreenPos().x <= right) {
                ImGui::SetCursorScreenPos(ImVec2(right, y));
                advanced_button(OfLines);
            }
        }
    }
    end_room_pane();
    card_shown = card_h > 0;
    if (card_h) {
        const ImVec2 card_pos(side ? width - 1 - card_w : 0, side ? top : top + height - card_h);
        if (begin_room_pane(" Selected", card_title(), card_pos, ImVec2(card_w, card_h))) {
            const auto origin = ImGui::GetWindowPos();
            const std::vector<Deed> deeds = card_deeds();
            // The buttons keep their place under the card where that leaves
            // the card five rows; on a lower pane they scroll with it.
            const int rows = deed_rows(deeds, card_w - 8);
            const float body = card_h - 3.f;
            const bool pinned = rows > 0 && body - rows - 1 >= 5;
            if (begin_body("##card", ImVec2(origin.x + 4, origin.y + 2), ImVec2(card_w - 5.f, std::max(1.f, pinned ? body - rows - 1 : body)))) {
                ImGui::PushTextWrapPos(card_w - 7.f);
                card(card_w - 8);
                ImGui::PopTextWrapPos();
                if (rows && !pinned) {
                    blank();
                    const ImVec2 at = ImGui::GetCursorScreenPos();
                    deed_rows(deeds, card_w - 8, &at);
                }
            }
            end_body();
            if (pinned) {
                // As in the footer of the room: one cell before the text above.
                const ImVec2 at(origin.x + 3, origin.y + 2 + body - rows);
                deed_rows(deeds, card_w - 8, &at);
            }
        }
        end_room_pane();
    }
    take_keys(stops);
    reveal = false;
}

bool exchange_key(int code, unsigned int rune) {
    // A dialog over the room keeps the keyboard.
    if (!has_keys()) return false;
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
    incoming_bays.clear();
    incoming_kept.clear();
    incoming_kept_for.clear();
    incoming_office = Office{"", 0};
}
extern "C" void board_jack(const char *name, const char *actor, const char *workstation, const char *assistant, const char *wake,
                           const char *folder, const char *profile, const char *branch, const char *busy, const char *state,
                           long long contact, int launch) {
    incoming_jacks.push_back({name, actor, workstation, assistant, wake, folder, profile, branch, busy, state, contact, launch != 0});
}
extern "C" void board_office(const char *address, long long entry) { incoming_office = Office{address, entry}; }
extern "C" void board_bay(const char *name, const char *state, const char *holder, const char *reason, long long expires) {
    incoming_bays.push_back({name, state, holder, reason, expires, {}});
}
extern "C" void board_bay_claim(const char *owner, const char *state) {
    if (!incoming_bays.empty()) incoming_bays.back().queue.push_back({owner, state});
}
extern "C" void board_kept(const char *extension) { incoming_kept_for = extension; }
extern "C" void board_kept_file(const char *name, const char *what, const char *git) { incoming_kept.push_back({name, what, git}); }
// The Extension whose folder the card wants read: the selected one, while
// its card is on screen and it has a folder on this workstation.
extern "C" const char *board_kept_wanted(void) {
    static std::string name;
    name.clear();
    if (room == RoomExchange && card_shown && chosen.kind == AnExtension)
        if (const Jack *j = jack_of(chosen.key))
            if (j->workstation.empty() && !j->folder.empty()) name = j->name;
    return name.c_str();
}
extern "C" void board_line_card(const char *name, const char *kind, int extensions, int paused) {
    incoming_lines.push_back({name, kind, extensions, paused != 0});
}
extern "C" void board_exchange_end(void) {
    jacks.swap(incoming_jacks);
    line_cards.swap(incoming_lines);
    bays.swap(incoming_bays);
    kept.swap(incoming_kept);
    kept_for.swap(incoming_kept_for);
    office = incoming_office;
    incoming_jacks.clear();
    incoming_lines.clear();
}
