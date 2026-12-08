// Roadmaps on the board: the "Where everyone is" dock under the Transcript
// and the Roadmaps room. Both draw the arcs the snapshot carries as data, so
// a lane or a station can be pointed at, selected and followed to its call.

#include "ui.h"

#include <algorithm>
#include <cmath>
#include <ctime>
#include <set>

namespace sb {

bool dock_open = true;

bool pulse_now() { return motion() && static_cast<int>(ImGui::GetTime() * 2) % 2 == 1; }

// A name in recent contact runs through the spectrum, as it does in the
// roster. Still, it is green.
void put_name(Pen &pen, const std::string &name, int width, bool recent) {
    const std::string shown = fit(name, width);
    if (!recent || !motion()) {
        pen.put(shown, recent ? ImU32(fore_green) : ImGui::GetColorU32(ImGuiCol_Text));
    } else {
        const double now = ImGui::GetTime();
        int i = 0;
        for (const char *p = shown.data(), *end = p + shown.size(); p < end; ++i) {
            unsigned int codepoint;
            const int n = ImTextCharFromUtf8(&codepoint, p, end);
            const float hue = static_cast<float>(std::fmod(now * 0.45 - i * 0.09, 1.0));
            pen.put(std::string(p, p + n), ImColor::HSV(hue < 0 ? hue + 1 : hue, 0.55f, 1.0f));
            p += n;
        }
    }
    pen.skip(width - cells(shown));
}

// The names on each side of a call, "a ⇄ b". A broadcast has no other side.
bool call_sides(const LiveCall &call, std::string &from, std::string &to) {
    const std::string mark = " ⇄ ";
    const size_t at = call.participants.find(mark);
    if (at == std::string::npos) return false;
    from = call.participants.substr(0, at);
    to = call.participants.substr(at + mark.size());
    return true;
}

bool call_is_open(const LiveCall &call) { return call.status == "open" || call.status == "deferred"; }

std::string call_number(int index) {
    static const char *const circled[] = {"①", "②", "③", "④", "⑤", "⑥", "⑦", "⑧", "⑨", "⑩",
                                          "⑪", "⑫", "⑬", "⑭", "⑮", "⑯", "⑰", "⑱", "⑲", "⑳"};
    if (index >= 0 && index < 20) return circled[index];
    return "(" + std::to_string(index + 1) + ")";
}

void open_call(int index) {
    if (index < 0 || index >= static_cast<int>(live_calls.size())) return;
    selected_call = index;
    enter_room(RoomBoard);
}

namespace {

struct Station {
    std::string id, name, description, status;
    bool detour;
};
struct Arc {
    std::string agent, arc, description, note;
    bool done;
    long long at;
    std::vector<Station> stations;
};
std::vector<Arc> arcs, incoming;
std::vector<std::string> recent_names;
// What an older PBX sends in place of data: the arcs as drawn rows.
std::string drawn_rows, drawn_inks;

std::string sel_agent;
int sel_station = -1; // -1 is the lane itself
std::set<std::string> open_lanes;
bool seeded = false, reveal = false;
std::vector<int> keys;
std::string clipboard;
bool fold_dock = false;

const char *const no_arcs_marker = "No lines on the map yet.";

const Arc *arc_of(const std::string &agent) {
    for (const auto &a : arcs)
        if (a.agent == agent) return &a;
    return nullptr;
}

// Every Extension has a lane. Those with an arc come first.
std::vector<std::string> lanes() {
    std::vector<std::string> out;
    for (const auto &name : known_extensions)
        if (arc_of(name)) out.push_back(name);
    for (const auto &a : arcs)
        if (std::find(out.begin(), out.end(), a.agent) == out.end()) out.push_back(a.agent);
    for (const auto &name : known_extensions)
        if (!arc_of(name)) out.push_back(name);
    return out;
}

int active_index(const Arc &a) {
    for (size_t i = 0; i < a.stations.size(); ++i)
        if (a.stations[i].status == "active") return static_cast<int>(i);
    return -1;
}

// Where the marker stands on the main line, counted from one. Zero is an arc
// that has not been started. A detour counts as the station it leaves from.
struct Progress {
    int at, total;
};
Progress progress(const Arc &a) {
    Progress p{0, 0};
    for (const auto &s : a.stations) {
        if (!s.detour) ++p.total;
        if (s.status == "active") p.at = p.total;
    }
    if (a.done) p.at = p.total;
    return p;
}

long long age_of(const Arc &a) { return a.at > 0 ? std::max<long long>(0, std::time(nullptr) - a.at) : -1; }

ImU32 age_ink(long long age) {
    if (age >= 24 * 3600) return fore_red;
    if (age >= 6 * 3600) return fore_yellow;
    return fore_muted;
}

const char *glyph_of(const Station &s, bool pulse) {
    if (s.status == "active") return pulse ? "◎" : "◉";
    if (s.status == "passed") return "●";
    if (s.status == "skipped") return "⊘";
    return "○";
}

ImU32 ink_of(const Station &s) {
    if (s.status == "active") return fore_yellow;
    if (s.status == "passed") return fore_green;
    return fore_muted;
}

// The main line drawn across: a mark for each station and a stretch of
// track between two. A spark runs along the travelled part.
struct RailCell {
    const char *glyph;
    ImU32 ink;
    bool travelled;
};
std::vector<RailCell> rail_of(const Arc &a, int width) {
    std::vector<const Station *> mains;
    int marker = -1;
    for (const auto &s : a.stations) {
        if (!s.detour) mains.push_back(&s);
        if (s.status == "active") marker = static_cast<int>(mains.size()) - 1;
    }
    const int n = static_cast<int>(mains.size());
    std::vector<RailCell> row;
    if (!n || width < 3) return row;
    if (a.done) marker = n;
    const bool pulse = pulse_now();
    if (n > width) {
        // Too many stations to mark each one: a bar in proportion.
        const int done = std::max(0, std::min(width - 1, marker * width / n));
        for (int i = 0; i < done; ++i) row.push_back({"━", fore_green, true});
        if (marker >= 0 && marker < n) row.push_back({pulse ? "◎" : "◉", fore_yellow, false});
        while (static_cast<int>(row.size()) < width) row.push_back({"┄", fore_muted, false});
        return row;
    }
    const int track = n > 1 ? std::min(3, (width - n) / (n - 1)) : 0;
    for (int i = 0; i < n; ++i) {
        const auto &s = *mains[i];
        // On a detour the marker stands at the station it left from.
        const bool here = i == marker && s.status != "active";
        row.push_back({here ? (pulse ? "◎" : "◉") : glyph_of(s, pulse), here ? ImU32(fore_yellow) : ink_of(s), i < marker});
        if (i + 1 < n)
            for (int k = 0; k < track; ++k)
                row.push_back({i < marker ? "━" : "┄", i < marker ? ImU32(fore_green) : ImU32(fore_muted), i < marker});
    }
    return row;
}
void put_rail(Pen &pen, const Arc &a, int width) {
    const auto row = rail_of(a, width);
    int travelled = 0;
    for (const auto &c : row) travelled += c.travelled ? 1 : 0;
    const int spark = motion() && travelled > 1 ? static_cast<int>(ImGui::GetTime() * 9) % (travelled + 14) : -1;
    int seen = 0;
    for (const auto &c : row) {
        const bool lit = c.travelled && seen++ == spark;
        pen.put(c.glyph, lit ? ImU32(fore_bright) : c.ink);
    }
    pen.skip(width - static_cast<int>(row.size()));
}

std::string count_text(const Arc &a, const char *joiner) {
    const Progress p = progress(a);
    return std::to_string(p.at) + joiner + std::to_string(p.total);
}

// The first open call an Extension is in, or -1.
int call_of(const std::string &agent) {
    for (size_t i = 0; i < live_calls.size(); ++i) {
        std::string from, to;
        if (call_is_open(live_calls[i]) && call_sides(live_calls[i], from, to) && (from == agent || to == agent))
            return static_cast<int>(i);
    }
    return -1;
}

void select(const std::string &agent, int station) {
    sel_agent = agent;
    sel_station = station;
    reveal = true;
}

void seed_selection() {
    if (seeded && (arc_of(sel_agent) || std::find(known_extensions.begin(), known_extensions.end(), sel_agent) != known_extensions.end()))
        return;
    if (arcs.empty() && known_extensions.empty()) return;
    seeded = true;
    sel_agent = arcs.empty() ? known_extensions.front() : arcs.front().agent;
    sel_station = -1;
    open_lanes.insert(sel_agent);
}

// ---------------------------------------------------------------- the dock

void dock_row(const std::string &agent, int name_width, int rail_width, float width) {
    ImGui::PushID(agent.c_str());
    const Arc *a = arc_of(agent);
    if (ImGui::Selectable("##lane", false, 0, ImVec2(std::max(1.f, width), 1))) open_roadmap(agent);
    if (ImGui::IsItemHovered())
        hint(a ? "Arc — the road this Extension posted for its work. Click to open it in Roadmaps."
               : "Arc — the road an Extension posts for its work. This one has not posted any.");
    if (ImGui::IsItemVisible()) {
        const auto origin = ImGui::GetItemRectMin();
        const auto end = ImGui::GetItemRectMax();
        auto *draw = ImGui::GetWindowDrawList();
        draw->PushClipRect(origin, end, true);
        Pen pen{draw, origin};
        put_name(pen, agent, name_width, is_recent(agent));
        pen.skip(2);
        const int room = static_cast<int>(end.x - pen.at.x) - 1;
        if (!a) {
            pen.put(fit("no arc posted", room), fore_muted);
        } else {
            put_rail(pen, *a, std::min(rail_width, std::max(3, room / 3)));
            pen.skip(2);
            const std::string count = count_text(*a, "/");
            pen.put(count, fore_muted);
            pen.skip(std::max(1, 7 - cells(count)));
            const int rest = static_cast<int>(end.x - pen.at.x) - 1;
            const int at = active_index(*a);
            std::string head = at >= 0 ? a->stations[at].name : a->done ? "finished · " + a->arc : "not started · " + a->arc;
            const long long age = age_of(*a);
            const std::string tail = age >= 6 * 3600 ? " · updated " + span_text(age) + " ago" : "";
            const int head_room = std::max(4, rest - cells(tail));
            head = fit(head, head_room);
            pen.put(head, at >= 0 ? ImGui::GetColorU32(ImGuiCol_Text) : ImU32(fore_muted));
            const int note_room = head_room - cells(head) - 3;
            if (at >= 0 && !a->note.empty() && note_room > 6) pen.put(" · " + fit(a->note, note_room), fore_muted);
            if (!tail.empty()) pen.put(tail, age_ink(age));
        }
        draw->PopClipRect();
    }
    ImGui::PopID();
}

// ---------------------------------------------------------------- the room

struct Columns {
    int name, arc, now, rail, count, updated, calls;
};

Columns lane_columns(int width, const std::vector<std::string> &names) {
    Columns c{9, 0, 0, 18, 8, 0, 0};
    for (const auto &n : names) c.name = std::max(c.name, std::min(16, cells(n)));
    int rest = width - 2 - c.name - 2 - c.rail - 2 - c.count;
    if (rest >= 58) {
        c.updated = 12;
        rest -= c.updated + 2;
    }
    if (rest >= 76) {
        c.calls = 20;
        rest -= c.calls + 2;
    }
    if (rest >= 44) {
        c.now = (rest - 4) * 2 / 5;
        c.arc = rest - 4 - c.now;
    } else {
        c.arc = std::max(8, rest - 2);
    }
    return c;
}

std::string calls_text(const std::string &agent) {
    for (size_t i = 0; i < live_calls.size(); ++i) {
        std::string from, to;
        const auto &call = live_calls[i];
        if (!call_is_open(call) || !call_sides(call, from, to) || (from != agent && to != agent)) continue;
        if (call.floor == agent) return "its turn in " + call_number(static_cast<int>(i));
        if (!call.floor.empty()) return "waits for " + call.floor + " " + call_number(static_cast<int>(i));
        return "in call " + call_number(static_cast<int>(i));
    }
    return "";
}

// One stop in the room's list, top to bottom, for the keyboard.
struct Stop {
    std::string agent;
    int station;
};

bool lane_row(const std::string &agent, const Columns &c, float width, bool selected) {
    const Arc *a = arc_of(agent);
    const bool open = open_lanes.count(agent) != 0;
    bool clicked = false;
    if (ImGui::Selectable("##lane", selected, 0, ImVec2(std::max(1.f, width), 1))) clicked = true;
    if (selected && reveal) ImGui::SetScrollHereY(0.3f);
    if (ImGui::IsItemVisible()) {
        const auto origin = ImGui::GetItemRectMin();
        const auto end = ImGui::GetItemRectMax();
        auto *draw = ImGui::GetWindowDrawList();
        draw->PushClipRect(origin, end, true);
        Pen pen{draw, origin};
        pen.put(a ? (open ? "▾ " : "▸ ") : "  ", fore_blue);
        put_name(pen, agent, c.name, is_recent(agent));
        pen.skip(2);
        if (!a) {
            pen.put("no arc posted", fore_muted);
        } else {
            const std::string arc = fit(a->arc, c.arc);
            pen.put(arc, ImGui::GetColorU32(ImGuiCol_Text));
            pen.skip(c.arc - cells(arc) + 2);
            if (c.now) {
                const int at = active_index(*a);
                const std::string now = fit(at >= 0 ? a->stations[at].name : a->done ? "finished" : "not started", c.now);
                pen.put(now, at >= 0 ? ImU32(fore_yellow) : a->done ? ImU32(fore_green) : ImU32(fore_muted));
                pen.skip(c.now - cells(now) + 2);
            }
            put_rail(pen, *a, c.rail);
            pen.skip(2);
            const std::string count = count_text(*a, " of ");
            pen.put(count, fore_muted);
            pen.skip(c.count - cells(count) + 2);
            if (c.updated) {
                const long long age = age_of(*a);
                const std::string updated = age < 0 ? "" : fit(span_text(age) + " ago", c.updated);
                pen.put(updated, age_ink(age));
                pen.skip(c.updated - cells(updated) + 2);
            }
            if (c.calls) pen.put(fit(calls_text(agent), c.calls), fore_blue);
        }
        draw->PopClipRect();
    }
    return clicked;
}

void station_row(const Arc &a, int index, float width, bool selected, bool last_main) {
    const auto &s = a.stations[index];
    ImGui::PushID(index);
    if (ImGui::Selectable("##station", selected, 0, ImVec2(std::max(1.f, width), 1))) select(a.agent, index);
    if (selected && reveal) ImGui::SetScrollHereY(0.5f);
    if (ImGui::IsItemVisible()) {
        const auto origin = ImGui::GetItemRectMin();
        const auto end = ImGui::GetItemRectMax();
        auto *draw = ImGui::GetWindowDrawList();
        draw->PushClipRect(origin, end, true);
        Pen pen{draw, ImVec2(origin.x + 4, origin.y)};
        const bool pulse = pulse_now();
        if (s.detour) {
            // A detour hangs from the main line, which goes on beneath it.
            pen.put(last_main ? "┗━━" : "┣━━", fore_violet);
            pen.put(glyph_of(s, pulse), ink_of(s));
            pen.skip(1);
        } else {
            pen.put(glyph_of(s, pulse), ink_of(s));
            pen.skip(2);
        }
        std::string tag;
        ImU32 tag_ink = fore_muted;
        if (s.status == "passed") tag = "done";
        if (s.status == "skipped") tag = "skipped";
        if (s.status == "active") {
            const long long age = age_of(a);
            tag = "◀ NOW";
            if (age >= 0) tag += " · said " + span_text(age) + " ago";
            tag_ink = fore_yellow;
        }
        if (s.detour) tag = tag.empty() ? "detour" : "detour · " + tag;
        const int room = static_cast<int>(end.x - pen.at.x) - cells(tag) - 4;
        const ImU32 name_ink = s.status == "active" ? ImU32(fore_yellow)
                               : s.status == "passed" ? ImGui::GetColorU32(ImGuiCol_Text)
                                                      : ImU32(fore_muted);
        pen.put(fit(s.name, std::max(4, room)), name_ink);
        if (!tag.empty()) draw->AddText(ImVec2(end.x - cells(tag) - 3, origin.y), tag_ink, tag.c_str());
        draw->PopClipRect();
    }
    ImGui::PopID();
}

// The stretch of line between two rows of an open lane.
void track_row(const char *glyph, ImU32 ink, const std::string &text = "") {
    const auto at = ImGui::GetCursorScreenPos();
    ImGui::Dummy(ImVec2(8, 1));
    if (!ImGui::IsItemVisible()) return;
    auto *draw = ImGui::GetWindowDrawList();
    draw->AddText(ImVec2(at.x + 4, at.y), ink, glyph);
    if (!text.empty()) draw->AddText(ImVec2(at.x + 10, at.y), fore_muted, text.c_str());
}

void open_lane(const Arc &a, float width, std::vector<Stop> &stops) {
    ImGui::PushID(a.agent.c_str());
    const int wrap_cells = std::max(20, static_cast<int>(width) - 8);
    if (!a.description.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_muted));
        ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 4);
        ImGui::PushTextWrapPos(ImGui::GetCursorPosX() + wrap_cells);
        ImGui::TextUnformatted(a.description.c_str());
        ImGui::PopTextWrapPos();
        ImGui::PopStyleColor();
        ImGui::Dummy(ImVec2(1, 1));
    }
    // Tracks between stations are drawn while the lane is short enough to
    // take the extra rows.
    const bool roomy = a.stations.size() <= 16;
    const int marker = active_index(a);
    int last_main = -1;
    for (size_t i = 0; i < a.stations.size(); ++i)
        if (!a.stations[i].detour) last_main = static_cast<int>(i);
    const bool flow = motion() && static_cast<int>(ImGui::GetTime() * 3) % 2 == 0;
    for (size_t i = 0; i < a.stations.size(); ++i) {
        const auto &s = a.stations[i];
        const int index = static_cast<int>(i);
        const bool after_last = last_main >= 0 && index > last_main;
        station_row(a, index, width, sel_agent == a.agent && sel_station == index, after_last);
        stops.push_back({a.agent, index});
        const bool travelled = a.done || (marker >= 0 && index < marker);
        const ImU32 ink = travelled ? ImU32(fore_green) : ImU32(fore_muted);
        const char *track = travelled ? (flow ? "┃" : "╏") : "┆";
        if (!motion() && travelled) track = "┃";
        if (index == marker && !a.note.empty()) {
            for (const char *p = a.note.c_str(), *end = p + a.note.size(); p < end;) {
                const char *next = ImGui::GetFont()->CalcWordWrapPositionA(1.0f, p, end, static_cast<float>(wrap_cells - 6));
                if (next == p) ++next;
                track_row(index < last_main ? "┆" : " ", fore_muted, std::string(p, next));
                p = next;
                while (p < end && *p == ' ') ++p;
            }
        }
        if (roomy && index < last_main && !(i + 1 < a.stations.size() && a.stations[i + 1].detour))
            track_row(track, ink);
    }
    int done = 0, detours = 0;
    for (const auto &s : a.stations) {
        done += s.status == "passed" ? 1 : 0;
        detours += s.detour ? 1 : 0;
    }
    std::string summary = std::to_string(a.stations.size()) + (a.stations.size() == 1 ? " station" : " stations") + " · " +
                          std::to_string(done) + " done";
    if (detours) summary += " · " + std::to_string(detours) + (detours == 1 ? " detour" : " detours");
    const long long age = age_of(a);
    if (age >= 0) summary += " · updated " + span_text(age) + " ago";
    if (age >= 24 * 3600) summary += " · may no longer be true";
    ImGui::Dummy(ImVec2(1, 1));
    ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 4);
    ImGui::TextColored(age >= 6 * 3600 ? static_cast<ImVec4>(ImColor(age_ink(age))) : static_cast<ImVec4>(fore_muted), "%s",
                       summary.c_str());
    ImGui::Dummy(ImVec2(1, 1));
    ImGui::PopID();
}

void section(const char *title) {
    ImGui::Dummy(ImVec2(1, 1));
    ImGui::TextColored(fore_blue, "%s", title);
}

std::string station_text(const Arc &a, const Station &s) {
    std::string text = a.agent + " · " + a.arc + "\n" + s.name;
    if (!s.description.empty()) text += "\n" + s.description;
    if (s.status == "active" && !a.note.empty()) text += "\nNow: " + a.note;
    return text;
}

void station_pane(const std::vector<std::string> &names) {
    const Arc *a = arc_of(sel_agent);
    if (!a) {
        if (sel_agent.empty() || names.empty()) {
            ImGui::TextColored(fore_muted, "%s", "Nothing selected.");
            return;
        }
        ImGui::TextColored(fore_yellow, "%s", sel_agent.c_str());
        ImGui::TextColored(fore_muted, "%s", "has not posted an arc.");
        section("HOW AN ARC GETS HERE");
        ImGui::TextWrapped("%s", "An assistant posts its arc with the roadmap_post tool and moves its marker with roadmap_at. "
                                 "Nothing is asked of you.");
        return;
    }
    int index = sel_station;
    if (index < 0 || index >= static_cast<int>(a->stations.size())) index = active_index(*a);
    if (index < 0) {
        ImGui::TextColored(fore_yellow, "%s", a->arc.c_str());
        ImGui::TextColored(fore_muted, "%s", a->done ? "finished" : "not started");
        if (!a->description.empty()) {
            section("WHAT IT IS FOR");
            ImGui::TextWrapped("%s", a->description.c_str());
        }
        return;
    }
    const auto &s = a->stations[index];
    ImGui::TextColored(static_cast<ImVec4>(ImColor(ink_of(s))), "%s", glyph_of(s, pulse_now()));
    ImGui::SameLine(0, 1);
    ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_yellow));
    ImGui::TextWrapped("%s", s.name.c_str());
    ImGui::PopStyleColor();
    int main_number = 0, mains = 0;
    for (int i = 0; i < static_cast<int>(a->stations.size()); ++i) {
        if (!a->stations[i].detour) ++mains;
        if (i == index) main_number = mains;
    }
    std::string where = s.detour ? "a detour from station " + std::to_string(main_number) + " of " + std::to_string(mains)
                                 : "station " + std::to_string(main_number) + " of " + std::to_string(mains);
    if (s.status == "active") where += " · " + a->agent + " is here";
    else if (s.status == "passed") where += " · done";
    else if (s.status == "skipped") where += " · skipped";
    ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_muted));
    ImGui::TextWrapped("%s", where.c_str());
    ImGui::PopStyleColor();
    if (!s.description.empty()) {
        section("WHAT IT IS");
        ImGui::TextWrapped("%s", s.description.c_str());
    }
    if (s.status == "active") {
        section("RIGHT NOW");
        if (a->note.empty()) ImGui::TextColored(fore_muted, "%s", "No note at this station.");
        else ImGui::TextWrapped("%s", a->note.c_str());
        const long long age = age_of(*a);
        if (age >= 0) {
            std::string said = "said " + span_text(age) + " ago";
            if (age >= 24 * 3600) said += " · may no longer be true";
            else if (age >= 6 * 3600) said += " · getting old";
            ImGui::TextColored(static_cast<ImVec4>(ImColor(age_ink(age))), "%s", said.c_str());
        }
    }
    int before = -1, after = -1;
    for (int i = index - 1; i >= 0 && before < 0; --i)
        if (!a->stations[i].detour) before = i;
    for (int i = index + 1; i < static_cast<int>(a->stations.size()) && after < 0; ++i)
        if (!a->stations[i].detour) after = i;
    if (before >= 0 || after >= 0) {
        section("AROUND IT");
        if (before >= 0) {
            ImGui::TextColored(fore_muted, "%s", "before ");
            ImGui::SameLine(0, 1);
            ImGui::TextWrapped("%s", a->stations[before].name.c_str());
        }
        if (after >= 0) {
            ImGui::TextColored(fore_muted, "%s", "after  ");
            ImGui::SameLine(0, 1);
            ImGui::TextWrapped("%s", a->stations[after].name.c_str());
        }
    }
    // What else this Extension is in: its open calls, and a Bay it holds.
    std::vector<std::string> also;
    int first_call = -1;
    for (size_t i = 0; i < live_calls.size(); ++i) {
        std::string from, to;
        const auto &call = live_calls[i];
        if (!call_is_open(call) || !call_sides(call, from, to) || (from != a->agent && to != a->agent)) continue;
        if (first_call < 0) first_call = static_cast<int>(i);
        std::string row = call_number(static_cast<int>(i)) + " call with " + (from == a->agent ? to : from);
        if (!call.floor.empty()) row += " · floor " + call.floor;
        also.push_back(row);
    }
    if (!also.empty()) {
        section("ALSO HAPPENING");
        for (const auto &row : also) ImGui::TextWrapped("%s", row.c_str());
    }
    ImGui::Dummy(ImVec2(1, 1));
    if (first_call >= 0) {
        if (ImGui::Button(("Open call " + call_number(first_call)).c_str())) open_call(first_call);
        if (ImGui::IsItemHovered()) hint("Call — a conversation between two Extensions. This opens it on the Board.");
        ImGui::SameLine(0, 2);
    }
    if (ImGui::Button("Copy text")) copy_text(station_text(*a, s));
    if (ImGui::IsItemHovered()) hint("Copies this station's name, description and note to your clipboard.");
}

void take_keys(const std::vector<Stop> &stops) {
    if (keys.empty()) return;
    int at = -1;
    for (size_t i = 0; i < stops.size(); ++i)
        if (stops[i].agent == sel_agent && stops[i].station == sel_station) at = static_cast<int>(i);
    if (at < 0)
        for (size_t i = 0; i < stops.size(); ++i)
            if (stops[i].agent == sel_agent && stops[i].station < 0) at = static_cast<int>(i);
    for (int key : keys) {
        if (stops.empty()) break;
        const int n = static_cast<int>(stops.size());
        if (key == 261 || key == 262) { // up, down
            at = at < 0 ? 0 : std::max(0, std::min(n - 1, at + (key == 262 ? 1 : -1)));
            select(stops[at].agent, stops[at].station);
        } else if (key == 'n' || key == 'p') {
            int next = at;
            for (int step = 1; step <= n; ++step) {
                const int i = ((at < 0 ? 0 : at) + (key == 'n' ? step : n - step)) % n;
                if (stops[i].station < 0 && stops[i].agent != sel_agent) {
                    next = i;
                    break;
                }
            }
            if (next >= 0) {
                at = next;
                select(stops[at].agent, -1);
                if (arc_of(sel_agent)) open_lanes.insert(sel_agent);
            }
        } else if (key == 13 || key == 256 || key == 257) { // enter, left, right
            if (sel_agent.empty() || !arc_of(sel_agent)) continue;
            const bool open = open_lanes.count(sel_agent) != 0;
            if (key == 257 || (key == 13 && !open)) open_lanes.insert(sel_agent);
            else if (key == 256 || sel_station < 0) {
                open_lanes.erase(sel_agent);
                select(sel_agent, -1);
            }
        } else if (key == 'c') {
            open_call(call_of(sel_agent));
        }
    }
    keys.clear();
}

} // namespace

bool is_recent(const std::string &agent) {
    return std::find(recent_names.begin(), recent_names.end(), agent) != recent_names.end();
}

bool has_roadmap(const std::string &agent) { return arc_of(agent) != nullptr; }

bool arc_now(const std::string &agent, ArcNow &out) {
    const Arc *a = arc_of(agent);
    if (!a) return false;
    const Progress p = progress(*a);
    const int at = active_index(*a);
    out = ArcNow{a->arc, at >= 0 ? a->stations[at].name : "", a->note, p.at, p.total, a->done, age_of(*a)};
    return true;
}

// The arcs are read while the dock is open or a room that shows them is.
bool roadmaps_wanted() { return room == RoomRoadmaps || room == RoomExchange || room == RoomPair || (room == RoomBoard && dock_open); }

void copy_text(const std::string &text) { clipboard = text; }

void open_roadmap(const std::string &agent) {
    enter_room(RoomRoadmaps);
    seeded = true;
    select(agent, -1);
    if (arc_of(agent)) open_lanes.insert(agent);
}

int dock_height(int available) {
    if (available < 16) return 0;
    // A pane is at least five rows tall, so the dock has room for two lanes.
    const int rows = std::max(2, static_cast<int>(lanes().size()));
    return std::min(rows, std::max(3, available / 4)) + 3;
}

void toggle_dock() { fold_dock = true; }

void draw_dock(ImVec2 position, ImVec2 size) {
    ImGui::SetNextWindowPos(position, ImGuiCond_Always);
    ImGui::SetNextWindowSize(size, ImGuiCond_Always);
    if (fold_dock) ImGui::SetNextWindowCollapsed(dock_open);
    else if (reset_layout) ImGui::SetNextWindowCollapsed(false);
    fold_dock = false;
    const bool expanded = begin_pane(" Where everyone is", ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoScrollbar |
                                                               ImGuiWindowFlags_NoScrollWithMouse | under_book());
    pane_frame("Where everyone is", expanded);
    dock_open = expanded;
    if (expanded) {
        clip_pane_content();
        const auto names = lanes();
        const auto origin = ImGui::GetWindowPos();
        const float width = size.x - 5;
        if (begin_body("##lanes", ImVec2(origin.x + 4, origin.y + 1), ImVec2(width, std::max(1.f, size.y - 2)))) {
            ImGui::Dummy(ImVec2(4, 1));
            if (names.empty()) {
                ImGui::TextColored(fore_muted, "%s", live ? "No Extensions on this Line yet." : "Open a Line to see its Extensions here.");
            } else if (arcs.empty() && !drawn_rows.empty() && drawn_rows.find(no_arcs_marker) == std::string::npos) {
                ImGui::TextColored(fore_yellow, "%s", "Restart the workstation PBX with this build to see each arc here.");
            } else {
                // The rail column is as wide as the longest rail drawn in it.
                int name_width = 4, rail_width = 3;
                for (const auto &n : names) {
                    name_width = std::max(name_width, std::min(14, cells(n)));
                    if (const Arc *a = arc_of(n)) rail_width = std::max(rail_width, static_cast<int>(rail_of(*a, 26).size()));
                }
                for (const auto &n : names) dock_row(n, name_width, rail_width, width - 2);
            }
        }
        end_body();
        ImGui::PopClipRect();
    }
    ImGui::End();
}

void draw_roadmaps_room(int width, int top, int height) {
    seed_selection();
    const auto names = lanes();
    // Side by side on a wide terminal, stacked on a narrow one. A very low
    // one keeps the lanes only.
    const bool side = width >= 104;
    const int station_w = side ? std::max(40, std::min(56, width / 3)) : width - 1;
    const int station_h = side ? height : height >= 12 ? std::max(7, height * 2 / 5) : 0;
    const ImVec2 lanes_pos(0, top), lanes_size(side ? width - 1 - station_w : width - 1, side ? height : height - station_h);
    std::vector<Stop> stops;
    if (begin_room_pane(" Roadmaps", "Roadmaps", lanes_pos, lanes_size)) {
        const auto origin = ImGui::GetWindowPos();
        const float inner = lanes_size.x - 5;
        const Columns c = lane_columns(static_cast<int>(inner) - 2, names);
        const bool fallback = arcs.empty() && !drawn_rows.empty() && drawn_rows.find(no_arcs_marker) == std::string::npos;
        ImGui::SetCursorScreenPos(ImVec2(origin.x + 3, origin.y + 2));
        if (!fallback && !names.empty()) {
            // Column heads share the lanes' positions.
            const auto at = ImGui::GetCursorScreenPos();
            auto *draw = ImGui::GetWindowDrawList();
            Pen pen{draw, at};
            pen.skip(2);
            pen.put("EXTENSION", fore_muted);
            pen.skip(c.name - 9 + 2);
            pen.put("ARC", fore_muted);
            pen.skip(c.arc - 3 + 2);
            if (c.now) {
                pen.put("NOW AT", fore_muted);
                pen.skip(c.now - 6 + 2);
            }
            pen.put("PROGRESS", fore_muted);
            pen.skip(c.rail - 8 + 2 + c.count + 2);
            if (c.updated) {
                pen.put("UPDATED", fore_muted);
                pen.skip(c.updated - 7 + 2);
            }
            if (c.calls) pen.put("IN CALLS", fore_muted);
        }
        if (begin_body("##lanes", ImVec2(origin.x + 4, origin.y + 3), ImVec2(inner, std::max(1.f, lanes_size.y - 4)))) {
            if (fallback) {
                ImGui::TextColored(fore_yellow, "%s", "This workstation's PBX is an older build. It sends arcs as drawn rows,");
                ImGui::TextColored(fore_yellow, "%s", "so stations cannot be selected until it is restarted with this build.");
                ImGui::Dummy(ImVec2(1, 1));
                status_lines(drawn_rows, drawn_inks, true);
            } else if (names.empty()) {
                ImGui::Dummy(ImVec2(1, 1));
                ImGui::TextColored(fore_blue, "%s", "No arcs on this Line yet.");
                ImGui::Dummy(ImVec2(1, 1));
                ImGui::TextColored(fore_muted, "%s", "An assistant posts its arc with roadmap_post and moves its marker with roadmap_at.");
            } else {
                for (const auto &name : names) {
                    ImGui::PushID(name.c_str());
                    const Arc *a = arc_of(name);
                    if (lane_row(name, c, inner - 2, sel_agent == name && sel_station < 0)) {
                        const bool was_selected = sel_agent == name && sel_station < 0;
                        if (a && (was_selected || !open_lanes.count(name))) {
                            if (open_lanes.count(name)) open_lanes.erase(name);
                            else open_lanes.insert(name);
                        }
                        sel_agent = name;
                        sel_station = -1;
                    }
                    if (ImGui::IsItemHovered())
                        hint("Lane — one Extension's arc. Click to select it; click again or press Enter to fold or unfold its stations.");
                    stops.push_back({name, -1});
                    ImGui::PopID();
                    if (a && open_lanes.count(name)) open_lane(*a, inner - 2, stops);
                }
            }
        }
        end_body();
    }
    end_room_pane();
    const ImVec2 station_pos(side ? width - 1 - station_w : 0, side ? top : top + height - station_h);
    if (!station_h) {
        take_keys(stops);
        reveal = false;
        return;
    }
    if (begin_room_pane(" Station", "Station", station_pos, ImVec2(station_w, station_h))) {
        const auto origin = ImGui::GetWindowPos();
        if (begin_body("##station", ImVec2(origin.x + 4, origin.y + 2), ImVec2(station_w - 5.f, std::max(1.f, station_h - 3.f)))) {
            ImGui::PushTextWrapPos(station_w - 7.f);
            station_pane(names);
            ImGui::PopTextWrapPos();
        }
        end_body();
    }
    end_room_pane();
    take_keys(stops);
    reveal = false;
}

} // namespace sb

using namespace sb;

extern "C" void board_arcs_begin(const char *rows, const char *inks) {
    incoming.clear();
    drawn_rows = rows;
    drawn_inks = inks;
}
extern "C" void board_arc(const char *agent, const char *arc, const char *description, const char *note, int done, long long at) {
    incoming.push_back({agent, arc, description, note, done != 0, at, {}});
}
extern "C" void board_station(const char *id, const char *name, const char *description, const char *status, int detour) {
    if (!incoming.empty()) incoming.back().stations.push_back({id, name, description, status, detour != 0});
}
extern "C" void board_arcs_end(const char *recent) {
    arcs.swap(incoming);
    incoming.clear();
    recent_names.clear();
    for (const char *p = recent; *p;) {
        const char *end = p;
        while (*end && *end != '\n') ++end;
        if (end > p) recent_names.emplace_back(p, end);
        p = *end ? end + 1 : end;
    }
}
extern "C" const char *board_take_clipboard() {
    static std::string taken;
    taken.swap(clipboard);
    clipboard.clear();
    return taken.c_str();
}
bool sb::roadmaps_key(int code, unsigned int rune) {
    const auto &g = *ImGui::GetCurrentContext();
    if (room != RoomRoadmaps || g.OpenPopupStack.Size) return false;
    // A dialog over the room keeps the keyboard.
    if (g.NavWindow && g.NavWindow->RootWindow != ImGui::FindWindowByName(" Roadmaps") &&
        g.NavWindow->RootWindow != ImGui::FindWindowByName(" Station"))
        return false;
    if (code == 261 || code == 262 || code == 13 || code == 256 || code == 257) {
        keys.push_back(code);
        return true;
    }
    if (rune == 'n' || rune == 'p' || rune == 'c') {
        keys.push_back(static_cast<int>(rune));
        return true;
    }
    return false;
}
