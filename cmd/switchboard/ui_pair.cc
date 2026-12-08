// The Pair room: the two assistants that yip pair set up on the Line on the
// board. Above, the two with the open call between them and who has its
// floor. Below, a pane for each: what it is doing now, its model, how full
// its context is, where its worktree stands, and the last things it was
// given, did and said.
//
// What an assistant is doing comes from the record it keeps of its own
// conversation, read on this workstation. A thing a record does not hold is
// not shown: only Codex records the size of the context window and the
// limits of the plan.

#include "ui.h"

#include <algorithm>
#include <ctime>

namespace sb {

namespace {

struct Limit {
    std::string name;
    int used;
    long long resets;
};
struct Event {
    long long at;
    std::string kind, name, text;
    bool failed;
};
struct Seat {
    std::string extension, assistant, pane, model, tokens_text, window_text, tree, branch, state, problem;
    long long tokens, window, since, last;
    int ahead, changed;
    bool missing, running;
    std::vector<Limit> limits;
    std::vector<Event> events;
};
struct Pair {
    // The Line it was read for. Another Line on the board has no pair until
    // a snapshot of its own says so.
    std::string line, name, repository;
    bool known, session, read;
    std::vector<Seat> seats;
};
Pair pair, incoming;

// A board that runs in a tmux pane can hand the keyboard to the pane of an
// assistant. The one it was asked for waits here until it is taken.
bool in_tmux = false;
std::string pane_wanted;
const char *const pane_hint = "Pane — a part of a tmux window with a terminal of its own. The key, or a click, puts the keyboard in this one.";

// The names yip pair gives the two, for the moment before they are read.
const char *const seat_names[2] = {"claude", "codex"};
// A row begins with what it is about, in a column of this width.
const int label_cells = 10;

long long ago(long long at) { return std::max<long long>(0, static_cast<long long>(std::time(nullptr)) - at); }

const Seat *seat_at(int index) {
    return index >= 0 && index < static_cast<int>(pair.seats.size()) ? &pair.seats[index] : nullptr;
}

bool reachable(const Seat *s) { return in_tmux && s && !s->pane.empty(); }

ImU32 text_ink() { return ImGui::GetColorU32(ImGuiCol_Text); }

// One row of a scrolling body, written with a pen. False while it is
// scrolled out of view.
bool row(float width, Pen &pen) {
    const ImVec2 at = ImGui::GetCursorScreenPos();
    ImGui::Dummy(ImVec2(std::max(1.f, width), 1));
    pen = Pen{ImGui::GetWindowDrawList(), at};
    return ImGui::IsItemVisible();
}

void label(Pen &pen, const char *name) {
    pen.put(name, fore_muted);
    pen.skip(label_cells - cells(name));
}

// What an assistant is doing now, and the lamp that says it.
struct Doing {
    const char *lamp;
    std::string text;
    ImU32 ink;
};

Doing doing(const Seat &s, bool brief) {
    const char *const join = brief ? " " : " for ";
    if (!s.running) {
        std::string text = pair.session ? "its pane is closed" : "not running";
        if (!brief && s.last > 0) text += " · last active " + span_text(ago(s.last)) + " ago";
        return Doing{"◌", text, pair.session ? ImU32(fore_yellow) : ImU32(fore_muted)};
    }
    const std::string length = s.since > 0 ? join + span_text(ago(s.since)) : std::string();
    if (s.state == "working") return Doing{pulse_now() ? "◎" : "◉", "working" + length, ImU32(fore_green)};
    if (s.state == "idle") return Doing{"○", "idle" + length, ImU32(fore_muted)};
    return Doing{"○", "running", ImU32(fore_muted)};
}

// ---------------------------------------------------------------- the cord

// The open call between the two, the newest where there are several. -1
// where there is none.
int cord_between(const std::string &a, const std::string &b) {
    int found = -1;
    for (size_t i = 0; i < live_calls.size(); ++i) {
        std::string from, to;
        const auto &call = live_calls[i];
        if (!call_is_open(call) || is_broadcast(call) || !call_sides(call, from, to)) continue;
        if (!((from == a && to == b) || (from == b && to == a))) continue;
        if (found < 0 || call.last > live_calls[found].last) found = static_cast<int>(i);
    }
    return found;
}

// A box of three rows for one of the two. Where a cord arrives, the side it
// arrives at is a jack.
void seat_box(ImDrawList *draw, ImVec2 at, int width, const std::string &name, const Seat *seat, bool first, bool plugged) {
    const std::string shown = fit(name, width - 6);
    Pen top{draw, at};
    top.put("┌─ ", fore_blue);
    put_name(top, shown, cells(shown), is_recent(name));
    std::string rest = " ";
    for (int x = 4 + cells(shown); x < width - 1; ++x) rest += "─";
    top.put(rest + "┐", fore_blue);

    const Doing now = seat ? doing(*seat, true) : Doing{"○", "reading…", ImU32(fore_muted)};
    Pen mid{draw, ImVec2(at.x, at.y + 1)};
    mid.put(!first && plugged ? "╡" : "│", fore_blue);
    mid.skip(1);
    mid.put(now.lamp, now.ink);
    mid.skip(1);
    mid.put(fit(now.text, width - 6), now.ink == ImU32(fore_muted) ? text_ink() : now.ink);
    draw->AddText(ImVec2(at.x + width - 1, at.y + 1), fore_blue, first && plugged ? "╞" : "│");

    std::string bottom = "└";
    for (int x = 1; x < width - 1; ++x) bottom += "─";
    draw->AddText(ImVec2(at.x, at.y + 2), fore_blue, (bottom + "┘").c_str());
}

// One of the two on a single row, for a room without the height for boxes:
// its lamp and its name, the lamp at the outer end. Where a cord arrives,
// the inner end is a jack.
void seat_end(ImDrawList *draw, ImVec2 at, int width, const std::string &name, const Seat *seat, bool first, bool plugged) {
    const std::string shown = fit(name, width - 4);
    const Doing now = seat ? doing(*seat, true) : Doing{"○", "", ImU32(fore_muted)};
    Pen pen{draw, at};
    if (first) {
        pen.put(now.lamp, now.ink);
        pen.skip(1);
        put_name(pen, shown, cells(shown), is_recent(name));
        pen.skip(width - 3 - cells(shown));
        pen.put(plugged ? "╞" : " ", fore_blue);
        return;
    }
    pen.put(plugged ? "╡" : " ", fore_blue);
    pen.skip(width - 3 - cells(shown));
    put_name(pen, shown, cells(shown), is_recent(name));
    pen.skip(1);
    pen.put(now.lamp, now.ink);
}

// The cells between the two boxes: the cord of their open call, with its
// number and subject and a head at the side that has the floor. A light
// runs along it toward that side while the assistant there is working.
void cord(ImDrawList *draw, ImVec2 at, int length, int call, const Seat *left, const Seat *right) {
    if (length <= 0) return;
    ImGui::SetCursorScreenPos(at);
    // Without its tmux session nobody is there to take a call, so the way
    // to start it stands where the cord would.
    const bool stopped = pair.read && !pair.session;
    if (call < 0 || stopped) {
        const std::string start_with = "yip pair" + (pair.name == "pair" ? std::string() : " " + pair.name);
        std::string words = stopped ? " no tmux session · start it with: " + start_with + " " : " no open call ";
        if (stopped && cells(words) > length - 2) words = " no tmux session ";
        if (cells(words) > length - 2) words.clear();
        const int start = (length - cells(words)) / 2;
        for (int x = 0; x < length; ++x)
            if (x < start || x >= start + cells(words)) draw->AddText(ImVec2(at.x + x, at.y), fore_faint, "┄");
        if (!words.empty()) draw->AddText(ImVec2(at.x + start, at.y), stopped ? ImU32(fore_yellow) : ImU32(fore_muted), words.c_str());
        ImGui::Dummy(ImVec2(static_cast<float>(length), 1));
        if (ImGui::IsItemHovered())
            hint(stopped ? ("Pair — its tmux session is not up. Start both assistants again, with their last conversations: " + start_with).c_str()
                         : "Call — a conversation between two Extensions. These two have no open one now.");
        return;
    }
    const LiveCall &c = live_calls[call];
    const std::string a = left ? left->extension : seat_names[0], b = right ? right->extension : seat_names[1];
    const bool to_right = c.floor == b, to_left = c.floor == a;
    const std::string number = call_number(call);
    // The line keeps three cells at each side of what it says.
    const int most = length - 8;
    std::string subject = most >= cells(number) + 4 ? fit(c.subject, most - cells(number) - 1) : std::string();
    std::string words = " " + number + (subject.empty() ? "" : " " + subject) + " ";
    if (cells(words) > length - 2) {
        words.clear();
        subject.clear();
    }
    const int start = (length - cells(words)) / 2;
    const Seat *holder = to_right ? right : to_left ? left : nullptr;
    const bool lit = holder && holder->running && holder->state == "working" && motion();
    const int light = lit ? static_cast<int>(ImGui::GetTime() * 24) % (length + 12) : -1;
    for (int x = 0; x < length; ++x) {
        if (x >= start && x < start + cells(words)) continue;
        const int along = to_left ? length - 1 - x : x;
        const bool bright = light >= 0 && along <= light && along > light - 3;
        const char *glyph = to_right && x == length - 1 ? "▸" : to_left && x == 0 ? "◂" : "═";
        draw->AddText(ImVec2(at.x + x, at.y), bright ? ImU32(fore_bright) : ImU32(fore_blue), glyph);
    }
    if (!words.empty()) {
        Pen pen{draw, ImVec2(at.x + start + 1, at.y)};
        pen.put(number, fore_yellow);
        if (!subject.empty()) {
            pen.skip(1);
            pen.put(subject, text_ink());
        }
    }
    if (ImGui::InvisibleButton("##cord", ImVec2(static_cast<float>(length), 1))) open_call(call);
    if (ImGui::IsItemHovered()) {
        const std::string floor = to_right || to_left ? c.floor + " has the floor" : "the floor is with neither";
        hint(("Cord — the open call between the two; " + floor + ". A click opens it on the Board.").c_str());
    }
}

void draw_cord_pane(int width, int top, int height) {
    // The pair and the repository it works in, where the frame has the width.
    const std::string title = fit("Pair · " + pair.name + (pair.repository.empty() ? "" : " · " + pair.repository), std::max(12, width - 16));
    const ImVec2 size(width - 1.f, static_cast<float>(height));
    // A pane of three rows is lower than the board lets a window be.
    ImGui::PushStyleVar(ImGuiStyleVar_WindowMinSize, ImVec2(1, 1));
    const bool open = begin_room_pane(" Pair", title.c_str(), ImVec2(0, static_cast<float>(top)), size);
    ImGui::PopStyleVar();
    if (open) {
        const auto origin = ImGui::GetWindowPos();
        // The boxes begin where the text of a room begins, and end as far
        // from the frame.
        const int inner = static_cast<int>(size.x) - 7;
        // A pane of three rows has one row for the two and their cord.
        const bool low = height < 5;
        const float rows = low ? 1.f : 3.f;
        if (begin_body("##cord", ImVec2(origin.x + 4, origin.y + 1), ImVec2(size.x - 5, rows))) {
            const ImVec2 at = ImGui::GetCursorScreenPos();
            auto *draw = ImGui::GetWindowDrawList();
            ImGui::Dummy(ImVec2(static_cast<float>(inner), rows));
            const Seat *left = seat_at(0), *right = seat_at(1);
            const std::string a = left ? left->extension : seat_names[0], b = right ? right->extension : seat_names[1];
            const int call = cord_between(a, b);
            const bool plugged = call >= 0 && !(pair.read && !pair.session);
            if (low) {
                // Each end is as wide as its name needs, and no wider than a
                // quarter of the row.
                const int most = std::max(8, inner / 4);
                const int first = std::min(most, cells(a) + 4), second = std::min(most, cells(b) + 4);
                const int gap = inner - first - second;
                seat_end(draw, at, first, a, left, true, plugged);
                seat_end(draw, ImVec2(at.x + first + gap, at.y), second, b, right, false, plugged);
                cord(draw, ImVec2(at.x + first, at.y), gap, call, left, right);
            } else {
                int box = std::max(12, std::min(30, (inner - 14) / 2));
                if (inner - 2 * box < 6) box = std::max(8, (inner - 6) / 2);
                const int gap = inner - 2 * box;
                seat_box(draw, at, box, a, left, true, plugged);
                seat_box(draw, ImVec2(at.x + box + gap, at.y), box, b, right, false, plugged);
                cord(draw, ImVec2(at.x + box, at.y + 1), gap, call, left, right);
            }
        }
        end_body();
    }
    end_room_pane();
}

// ------------------------------------------------------- one assistant's pane

void now_row(const Seat &s, int index, float span) {
    const Doing now = doing(s, false);
    // Where the board can hand the keyboard over, the key that does it
    // stands at the end of the row and can be clicked. It keeps clear of
    // the cells a scrollbar takes when the pane has more rows than fit.
    const char key[2] = {static_cast<char>('1' + index), 0};
    const char *const word = " its pane";
    const float way = static_cast<float>(1 + cells(word)), clear = 2;
    const bool with_way = reachable(&s) && label_cells + 2 + cells(now.text) + 2 + way + clear <= span;
    const float text_span = with_way ? span - way - clear : span;
    Pen pen{};
    const bool shown = row(text_span, pen);
    if (ImGui::IsItemHovered())
        hint("Now — what its record says it is doing. It works from the moment it is given something until its turn ends.");
    if (with_way) {
        ImGui::SameLine(0, 0);
        const ImVec2 at = ImGui::GetCursorScreenPos();
        ImGui::PushID(s.extension.c_str());
        if (ImGui::InvisibleButton("##pane", ImVec2(way, 1))) pane_wanted = s.pane;
        ImGui::PopID();
        const bool over = ImGui::IsItemHovered();
        if (over) hint(pane_hint);
        if (ImGui::IsItemVisible()) {
            Pen to{ImGui::GetWindowDrawList(), at};
            to.put(key, over ? ImU32(fore_bright) : ImU32(fore_yellow));
            to.put(word, over ? ImU32(fore_bright) : text_ink());
        }
    }
    if (!shown) return;
    label(pen, "Now");
    pen.put(now.lamp, now.ink);
    pen.skip(1);
    pen.put(fit(now.text, static_cast<int>(text_span) - label_cells - 2), now.ink == ImU32(fore_muted) ? text_ink() : now.ink);
}

void model_row(const Seat &s, float span) {
    if (s.model.empty()) return;
    Pen pen{};
    if (!row(span, pen)) return;
    label(pen, "Model");
    pen.put(fit(s.model, static_cast<int>(span) - label_cells), text_ink());
}

// A gauge of ten cells where the record holds the size of the window. Where
// it does not, the number of tokens stands alone: a share of an unknown
// whole is not drawn.
void context_row(const Seat &s, float span) {
    if (s.tokens <= 0) return;
    Pen pen{};
    const bool shown = row(span, pen);
    if (ImGui::IsItemHovered())
        hint(s.window > 0 ? "Context — how much of its context window the assistant has filled. A full window is compacted: summed up to make room."
                          : "Context — the tokens the assistant holds now. Claude Code's record has no size of the window, so no share is drawn.");
    if (!shown) return;
    label(pen, "Context");
    if (s.window <= 0) {
        pen.put(fit(s.tokens_text + " tokens", static_cast<int>(span) - label_cells), text_ink());
        return;
    }
    const int percent = static_cast<int>(std::min<long long>(100, s.tokens * 100 / s.window));
    const int filled = std::max(1, std::min(10, (percent + 5) / 10));
    const ImU32 ink = percent >= 85 ? ImU32(fore_red) : percent >= 60 ? ImU32(fore_yellow) : ImU32(fore_green);
    std::string on, off;
    for (int i = 0; i < 10; ++i) (i < filled ? on : off) += i < filled ? "▰" : "▱";
    pen.put(on, ink);
    pen.put(off, fore_faint);
    pen.skip(2);
    pen.put(std::to_string(percent) + "%", ink);
    pen.put(fit(" of " + s.window_text + " tokens", static_cast<int>(span) - label_cells - 16), text_ink());
}

void limits_row(const Seat &s, float span) {
    if (s.limits.empty()) return;
    Pen pen{};
    const bool shown = row(span, pen);
    if (ImGui::IsItemHovered()) hint("Limits — how much of the plan's allowance is used in each of its windows, as Codex records it with an answer.");
    if (!shown) return;
    label(pen, "Limits");
    const float end = pen.at.x + span - label_cells;
    for (size_t i = 0; i < s.limits.size(); ++i) {
        const auto &l = s.limits[i];
        const std::string text = l.name + " " + std::to_string(l.used) + "% used";
        if (pen.at.x + (i ? 3 : 0) + cells(text) > end) break;
        if (i) pen.put(" · ", fore_muted);
        pen.put(text, l.used >= 90 ? ImU32(fore_red) : l.used >= 70 ? ImU32(fore_yellow) : text_ink());
    }
}

void worktree_row(const Seat &s, float span) {
    Pen pen{};
    const bool shown = row(span, pen);
    if (ImGui::IsItemHovered())
        hint(("Worktree — its own checkout of the repository, on its own branch: " + s.tree +
              ". Ahead counts its commits that the main checkout does not have.")
                 .c_str());
    if (!shown) return;
    label(pen, "Worktree");
    const int most = static_cast<int>(span) - label_cells;
    if (s.missing) {
        pen.put(fit("not there: " + s.tree, most), fore_red);
        return;
    }
    const std::string ahead = " · " + std::to_string(s.ahead) + " ahead";
    const std::string changed = s.changed ? " · " + std::to_string(s.changed) + " changed" : " · clean";
    const std::string branch = fit(s.branch.empty() ? "no branch" : s.branch, std::max(6, most - cells(ahead) - cells(changed)));
    pen.put(branch, text_ink());
    pen.put(ahead, s.ahead ? text_ink() : ImU32(fore_muted));
    pen.put(changed, s.changed ? ImU32(fore_yellow) : ImU32(fore_muted));
}

// Where it says it is on the arc it posted, for an assistant that posted one.
void arc_row(const Seat &s, float span) {
    ArcNow arc{};
    if (!arc_now(s.extension, arc)) return;
    const ImVec2 at = ImGui::GetCursorScreenPos();
    Pen pen{};
    ImGui::PushID(s.extension.c_str());
    if (ImGui::InvisibleButton("##arc", ImVec2(std::max(1.f, span), 1))) open_roadmap(s.extension);
    ImGui::PopID();
    if (ImGui::IsItemHovered()) hint("Arc — the road an assistant posted for its work. A click opens it in Roadmaps.");
    if (!ImGui::IsItemVisible()) return;
    pen = Pen{ImGui::GetWindowDrawList(), at};
    label(pen, "Arc");
    const bool placed = !arc.done && !arc.station.empty();
    pen.put(placed ? (pulse_now() ? "◎" : "◉") : "○", placed ? ImU32(fore_yellow) : ImU32(fore_muted));
    pen.skip(1);
    std::string place = arc.done ? "finished" : arc.station.empty() ? "not started" : arc.station;
    if (placed) place += " · " + std::to_string(arc.at) + " of " + std::to_string(arc.total);
    pen.put(fit(place + " · " + arc.arc, static_cast<int>(span) - label_cells - 2), text_ink());
}

void rule(float span) {
    Pen pen{};
    if (!row(span, pen)) return;
    std::string line;
    for (int x = 0; x < static_cast<int>(span) - 1; ++x) line += "─";
    pen.put(line, fore_faint);
}

const char *const record_hint =
    "Record — what an assistant keeps of its own conversation. These lines are its newest; they stay on this workstation.";

// The last things it was given, did and said, the newest at the bottom.
void event_row(const Event &e, float span) {
    Pen pen{};
    const bool shown = row(span, pen);
    if (ImGui::IsItemHovered()) hint(record_hint);
    if (!shown) return;
    char clock[8] = "     ";
    if (e.at > 0) {
        const std::time_t at = static_cast<std::time_t>(e.at);
        std::tm local{};
        if (localtime_r(&at, &local)) std::strftime(clock, sizeof clock, "%H:%M", &local);
    }
    pen.put(clock, fore_muted);
    pen.skip(2);
    const bool tool = e.kind == "tool";
    const std::string what = fit(tool ? e.name : e.kind, 12);
    pen.put(what, tool ? ImU32(fore_blue) : e.kind == "says" ? ImU32(fore_green) : e.kind == "prompt" ? ImU32(fore_yellow) : ImU32(fore_violet));
    pen.skip(13 - cells(what));
    pen.put(e.failed ? "✗" : " ", fore_red);
    pen.skip(1);
    pen.put(fit(e.text, static_cast<int>(span) - 22), e.failed ? ImU32(fore_red) : text_ink());
}

void seat_rows(const Seat &s, int index, float span, int rows) {
    now_row(s, index, span);
    model_row(s, span);
    context_row(s, span);
    limits_row(s, span);
    worktree_row(s, span);
    arc_row(s, span);
    rule(span);
    const int head = static_cast<int>(ImGui::GetCursorPosY());
    if (!s.problem.empty()) {
        for (const auto &line : wrap_lines(s.problem, static_cast<int>(span) - 1)) {
            Pen pen{};
            if (row(span, pen)) pen.put(line, fore_yellow);
        }
    }
    // As many of the newest as the pane has rows for, and three at least:
    // a low pane scrolls.
    const int used = static_cast<int>(ImGui::GetCursorPosY()) - head;
    const bool working = s.running && s.state == "working";
    const int room = std::max(3, rows - head - used - (working ? 1 : 0));
    const int count = static_cast<int>(s.events.size());
    for (int i = std::max(0, count - room); i < count; ++i) event_row(s.events[i], span);
    // While it works, a mark under the last line stands for the next one.
    if (working) {
        Pen pen{};
        if (row(span, pen)) pen.put(pulse_now() ? " " : "▍", fore_green);
    }
}

void seat_pane(const char *name, int index, ImVec2 position, ImVec2 size) {
    const Seat *seat = seat_at(index);
    const std::string title = seat ? seat->extension + " · " + seat->assistant : seat_names[index];
    if (begin_room_pane(name, title.c_str(), position, size)) {
        const auto origin = ImGui::GetWindowPos();
        const float inner = size.x - 5;
        const float rows = std::max(1.f, size.y - 3);
        if (begin_body("##seat", ImVec2(origin.x + 4, origin.y + 2), ImVec2(inner, rows))) {
            if (seat) seat_rows(*seat, index, inner - 2, static_cast<int>(rows));
            else ImGui::TextColored(fore_muted, "%s", "Reading its record…");
        }
        end_body();
    }
    end_room_pane();
}

} // namespace

bool pair_known() { return pair.known && pair.line == live_line; }

bool pair_reach(int index) { return pair_known() && reachable(seat_at(index)); }

// The possessive of the assistant's name, for the key that leads to its pane.
std::string pair_pane_label(int index) {
    const Seat *seat = seat_at(index);
    return (seat ? seat->extension : std::string(seat_names[index])) + "'s pane";
}

const char *pair_pane_gloss() { return pane_hint; }

// Asks for the pane of the first or the second, where the board can reach it.
bool pair_go(int index) {
    if (!pair_reach(index)) return false;
    pane_wanted = pair.seats[index].pane;
    return true;
}
void pair_go_first() { pair_go(0); }
void pair_go_second() { pair_go(1); }

// The room's keys: 1 and 2 lead to the panes of the two. A menu or a dialog
// that has the keyboard keeps it.
bool pair_key(int code, unsigned int rune) {
    if (code != 0 || (rune != '1' && rune != '2')) return false;
    if (dialog_has_keys() || ImGui::GetCurrentContext()->OpenPopupStack.Size) return false;
    return pair_go(static_cast<int>(rune - '1'));
}

void draw_pair_room(int width, int top, int height) {
    // Side by side on a wide terminal, one above the other on a narrow one.
    const bool beside = width >= 100;
    // The two with their cord stand above where that leaves each pane its
    // rows: in boxes where a pane keeps twelve, on one row where it keeps
    // seven, as in the pane yip pair gives the board.
    const int share = beside ? 1 : 2;
    const int above = (height - 5) / share >= 12 ? 5 : (height - 3) / share >= 7 ? 3 : 0;
    if (above) draw_cord_pane(width, top, above);
    const float y = static_cast<float>(top + above), rest = static_cast<float>(height - above);
    if (beside) {
        const float first = static_cast<float>(width / 2);
        seat_pane(" Pair one", 0, ImVec2(0, y), ImVec2(first, rest));
        seat_pane(" Pair two", 1, ImVec2(first, y), ImVec2(width - 1 - first, rest));
    } else {
        const float first = static_cast<float>(static_cast<int>(rest + 1) / 2);
        seat_pane(" Pair one", 0, ImVec2(0, y), ImVec2(width - 1.f, first));
        seat_pane(" Pair two", 1, ImVec2(0, y + first), ImVec2(width - 1.f, rest - first));
    }
}

} // namespace sb

using namespace sb;

extern "C" void board_pair_begin(const char *name, const char *repository, int session, int read) {
    incoming = Pair{live_line, name, repository, true, session != 0, read != 0, {}};
}
extern "C" void board_pair_seat(const char *extension, const char *assistant, const char *pane, const char *model, const char *tokens_text,
                                const char *window_text, long long tokens, long long window, const char *tree, const char *branch,
                                int ahead, int changed, int missing, int running, const char *state, long long since, long long last,
                                const char *problem) {
    incoming.seats.push_back({extension, assistant, pane, model, tokens_text, window_text, tree, branch, state, problem, tokens, window, since,
                              last, ahead, changed, missing != 0, running != 0, {}, {}});
}
extern "C" void board_pair_limit(const char *name, int used, long long resets) {
    if (!incoming.seats.empty()) incoming.seats.back().limits.push_back({name, used, resets});
}
extern "C" void board_pair_event(long long at, const char *kind, const char *name, const char *text, int failed) {
    if (!incoming.seats.empty()) incoming.seats.back().events.push_back({at, kind, name, text, failed != 0});
}
extern "C" void board_pair_end(void) {
    pair = incoming;
    incoming = Pair{};
}
extern "C" void board_pair_none(void) { pair = Pair{}; }
extern "C" void board_in_tmux(int yes) { in_tmux = yes != 0; }
extern "C" const char *board_take_pane(void) {
    static std::string taken;
    taken.swap(pane_wanted);
    pane_wanted.clear();
    return taken.c_str();
}
