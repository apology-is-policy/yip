// The jobs strip: one row above the hint line, there while a job waits. A
// job is work that was begun in a dialog and left unfinished; what it is, and
// what it waits for, comes from the dialog that still holds it (bridge.cc).
// The strip names each job and leads back to it.

#include "ui.h"

#include <algorithm>
#include <map>

namespace sb {

namespace {

// The parked jobs, in the order they came to the strip.
std::vector<Job> strip;
// When each came, or last ended a task: F12 opens the newest first, and a
// light runs along a job that has just come.
std::map<int, double> landed;
// What the hint line was last told about each.
std::map<int, std::string> told;

// The height of the terminal when the row was last asked for, and the least
// height at which it is drawn.
int seen_height = 0;
const int least_height = 12;

const char *const strip_hint = "Jobs — work you began and left. F12 opens the newest again; a click opens the one clicked.";
const double light_seconds = 0.8;

// The cells from one on, n of them.
std::string cut(const std::string &text, int from, int n) {
    size_t begin = text.size(), end = text.size();
    int cell = -1;
    for (size_t i = 0; i < text.size(); ++i) {
        if ((static_cast<unsigned char>(text[i]) & 0xc0) == 0x80) continue;
        ++cell;
        if (cell == from) begin = i;
        if (cell == from + n) {
            end = i;
            break;
        }
    }
    return begin < end ? text.substr(begin, end - begin) : "";
}

void open_newest() {
    int best = -1;
    double when = -1;
    for (const auto &job : strip)
        if (landed[job.view] >= when) {
            when = landed[job.view];
            best = job.view;
        }
    if (best >= 0) resume_job(best);
}

// What the hint line says once when a job comes to the strip or ends there.
std::string word_on(const Job &job) {
    if (!job.said.empty()) return job.said;
    switch (job.mark) {
    case 1:
        return "Still working — " + job.what + " goes on with its dialog closed. Its row under the room says when it ends.";
    case 2:
        return "Done — " + job.what + " ended with its dialog closed. F12 or a click on it shows the result.";
    case 3:
        return "Failed — " + job.what + " ended with its dialog closed. F12 or a click on it shows why.";
    }
    return "Parked — " + job.what + " waits in the row under the room. F12 or a click on it opens it again.";
}

} // namespace

void jobs_refresh() {
    const std::vector<Job> now = jobs_now();
    std::vector<Job> next;
    // A job keeps its place; a new one joins at the end.
    for (const auto &old : strip)
        for (const auto &job : now)
            if (job.view == old.view) next.push_back(job);
    for (const auto &job : now)
        if (!told.count(job.view)) next.push_back(job);
    std::stable_partition(next.begin(), next.end(), [](const Job &job) { return job.pinned; });
    std::map<int, bool> seen;
    for (const auto &job : next) {
        seen[job.view] = true;
        // The hint line is told of a job when it comes, and again when what
        // is said of it changes: a task that ended, a wait that is over.
        // That makes it the newest.
        const std::string word = word_on(job);
        const auto before = told.find(job.view);
        if (before != told.end() && before->second == word) continue;
        told[job.view] = word;
        landed[job.view] = ImGui::GetTime();
        announce(word);
    }
    for (auto it = landed.begin(); it != landed.end();) it = seen.count(it->first) ? std::next(it) : landed.erase(it);
    // What was said of a job that has left the row is no longer true.
    for (auto it = told.begin(); it != told.end();) {
        if (seen.count(it->first)) {
            ++it;
            continue;
        }
        withdraw(it->second);
        it = told.erase(it);
    }
    strip.swap(next);
}

const std::vector<Job> &parked_jobs() { return strip; }

int jobs_row(int height) {
    seen_height = height;
    return !strip.empty() && height >= least_height ? 1 : 0;
}

void draw_jobs(int width, int y) {
    if (strip.empty()) return;
    auto *top = ImGui::GetForegroundDrawList();
    const ImU32 text = ImGui::GetColorU32(ImGuiCol_Text);
    const double now = ImGui::GetTime();
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowMinSize, ImVec2(1, 1));
    ImGui::SetNextWindowPos(ImVec2(0, static_cast<float>(y)), ImGuiCond_Always);
    ImGui::SetNextWindowSize(ImVec2(static_cast<float>(width), 1), ImGuiCond_Always);
    if (ImGui::Begin("##jobs", nullptr,
                     ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoScrollbar |
                         ImGuiWindowFlags_NoScrollWithMouse | ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBringToFrontOnFocus |
                         ImGuiWindowFlags_NoNav | ImGuiWindowFlags_NoFocusOnAppearing | ImGuiWindowFlags_NoBackground)) {
        // The text goes on the list above every window, one column left of
        // its button, as on the key bar.
        ImGui::SetCursorPos(ImVec2(1, 0));
        {
            const auto at = ImGui::GetCursorScreenPos();
            const bool pressed = ImGui::InvisibleButton("##newest", ImVec2(8, 1));
            const bool hovered = ImGui::IsItemHovered();
            if (hovered) hint(strip_hint);
            top->AddText(ImVec2(at.x - 1, at.y), hovered ? ImU32(fore_bright) : ImU32(fore_yellow), "F12");
            top->AddText(ImVec2(at.x + 3, at.y), hovered ? ImU32(fore_bright) : ImU32(fore_muted), "Jobs");
            if (pressed) open_newest();
        }
        // Each job is followed by the two cells of its drop mark and two
        // blank ones. Jobs that do not fit give way to a count.
        const int first = 11, least = 14, count = static_cast<int>(strip.size());
        const int avail = width - 1 - first;
        int shown = std::max(1, std::min(count, avail / (least + 4)));
        if (shown < count) shown = std::max(1, std::min(count, (avail - 9) / (least + 4)));
        const int share = std::max(6, (avail - (shown < count ? 9 : 0)) / shown - 4);
        static const char *const spinner[] = {"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"};
        for (int i = 0; i < shown; ++i) {
            const Job &job = strip[i];
            const std::string name = job_name(job);
            const std::string number = call_number(i) + " ";
            std::string state = job.state;
            if (job.mark == 1) state = motion() ? std::string(spinner[static_cast<int>(now * 10) % 10]) + " " + state : state + "…";
            const int inner = share - 2;
            // The step a job is at stands before what it waits for, where
            // the row has the width for all of it.
            if (!job.step.empty() && cells(name) + 3 + cells(job.step) + 3 + cells(state) <= inner) state = job.step + " · " + state;
            // Where both do not fit, the name gives way until ten cells are
            // left for what the job waits for. Where there is no width for
            // that either, the name stands alone.
            int name_cells = cells(name);
            if (name_cells + 3 + cells(state) > inner && inner >= 22) name_cells = std::min(name_cells, inner - 10);
            const std::string what = fit(name, std::min(name_cells, inner));
            const int room_for_state = inner - cells(what);
            state = room_for_state >= 8 ? fit(" · " + state, room_for_state) : "";
            const std::string all = number + what + state;
            const int span = cells(all);
            ImGui::SameLine(static_cast<float>(i == 0 ? first : 0), i == 0 ? -1.f : 2.f);
            ImGui::PushID(job.view);
            const auto at = ImGui::GetCursorScreenPos();
            const bool pressed = ImGui::InvisibleButton("##job", ImVec2(static_cast<float>(span), 1));
            const bool hovered = ImGui::IsItemHovered();
            ImGui::SameLine(0, 0);
            bool drop = false, drop_hovered = false;
            if (job.droppable) {
                drop = ImGui::InvisibleButton("##drop", ImVec2(2, 1));
                drop_hovered = ImGui::IsItemHovered();
            } else {
                ImGui::Dummy(ImVec2(2, 1));
            }
            ImGui::PopID();
            if (hovered)
                hint((job.about.empty() ? "Job — " + name + (job.step.empty() ? "" : ", " + job.step) + ": " + job.state + ". A click opens it where you left it." : job.about).c_str());
            if (drop_hovered) hint((job.drops.empty() ? "Drop — a click forgets " + name + " and what was entered for it." : job.drops).c_str());
            const float x = at.x - 1;
            // The light under the pointer reaches from the cell before the
            // job to its drop mark.
            if (hovered || drop_hovered) top->AddRectFilled(ImVec2(x, at.y), ImVec2(x + span + (job.droppable ? 2 : 1), at.y), back_hover);
            // A job that ended a task asks for the operator: it blinks.
            const bool calls = job.mark >= 2 && pulse_now();
            const ImU32 state_ink = job.mark == 1 ? ImU32(fore_blue) : job.mark == 2 ? ImU32(fore_green) : job.mark == 3 ? ImU32(fore_red) : ImU32(fore_muted);
            top->AddText(ImVec2(x, at.y), hovered || calls ? ImU32(fore_bright) : ImU32(fore_yellow), number.c_str());
            top->AddText(ImVec2(x + cells(number), at.y), hovered ? ImU32(fore_bright) : text, what.c_str());
            top->AddText(ImVec2(x + cells(number) + cells(what), at.y), hovered || calls ? ImU32(fore_bright) : state_ink, state.c_str());
            if (job.droppable && (hovered || drop_hovered)) top->AddText(ImVec2(x + span + 1, at.y), drop_hovered ? ImU32(fore_red) : ImU32(fore_muted), "×");
            // A light runs once along a job that has just come.
            const double age = now - landed[job.view];
            if (motion() && age >= 0 && age < light_seconds && !hovered) {
                const int head = static_cast<int>(age / light_seconds * (span + 3)) - 3;
                for (int k = std::max(0, head); k < std::min(span, head + 3); ++k)
                    top->AddText(ImVec2(x + k, at.y), fore_bright, cut(all, k, 1).c_str());
            }
            if (pressed) resume_job(job.view);
            if (drop) drop_job(job.view);
        }
        if (shown < count) {
            ImGui::SameLine(0, 2);
            const auto at = ImGui::GetCursorScreenPos();
            const std::string more = "+" + std::to_string(count - shown) + " more";
            ImGui::Dummy(ImVec2(static_cast<float>(cells(more)), 1));
            if (ImGui::IsItemHovered()) hint(strip_hint);
            top->AddText(ImVec2(at.x - 1, at.y), fore_muted, more.c_str());
        }
    }
    ImGui::End();
    ImGui::PopStyleVar(2);
}

} // namespace sb

using namespace sb;

// F12: the newest of the jobs that wait.
extern "C" void board_jobs() { open_newest(); }
// Whether the terminal has a row for the jobs. The Team room's helper runs
// off screen only while the row can say so.
extern "C" int board_jobs_fit() { return seen_height == 0 || seen_height >= least_height; }
