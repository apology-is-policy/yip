// Widgets the vendored toolkit does not draw for a terminal: the frame around
// a menu, a list or a tooltip.
#include <algorithm>
#include <string>
#include <vector>

#include "ui.h"

namespace sb {

// The toolkit fills a window's ground from its position to two cells short of
// its width and one row short of its height, both ends included. The frame
// takes the outermost of those cells; the content stays one blank cell inside.
void frame_popups() {
    auto &g = *ImGui::GetCurrentContext();
    for (ImGuiWindow *w : g.Windows) {
        if (!w->Active || w->Hidden || !(w->Flags & (ImGuiWindowFlags_Popup | ImGuiWindowFlags_Tooltip))) continue;
        const int left = static_cast<int>(w->Pos.x), top = static_cast<int>(w->Pos.y);
        const int right = left + static_cast<int>(w->Size.x) - 2, bottom = top + static_cast<int>(w->Size.y) - 1;
        if (right - left < 2 || bottom - top < 2) continue;
        std::string rule;
        for (int x = left + 1; x < right; ++x) rule += "─";
        auto *draw = w->DrawList;
        // A glyph shows one cell right of where it is put.
        draw->PushClipRect(ImVec2(left - 1, top), ImVec2(right + 2, bottom + 1), false);
        draw->AddText(ImVec2(left - 1, top), fore_blue, ("┌" + rule + "┐").c_str());
        draw->AddText(ImVec2(left - 1, bottom), fore_blue, ("└" + rule + "┘").c_str());
        for (int y = top + 1; y < bottom; ++y) {
            draw->AddText(ImVec2(left - 1, y), fore_blue, "│");
            draw->AddText(ImVec2(right - 1, y), fore_blue, "│");
        }
        draw->PopClipRect();
    }
}

namespace {
float label_column = 0;
bool label_clicked = false;
}

void label_focus() {
    if (label_clicked) ImGui::SetKeyboardFocusHere();
    label_clicked = false;
}

void label_open(const char *list) {
    if (label_clicked) ImGui::OpenPopup(list);
    label_clicked = false;
}

std::string plain_label(const std::string &label, bool *optional) {
    const std::string suffix = " (optional)";
    const bool has = label.size() > suffix.size() &&
                     label.compare(label.size() - suffix.size(), suffix.size(), suffix) == 0;
    if (optional) *optional = has;
    return has ? label.substr(0, label.size() - suffix.size()) : label;
}

void begin_form(const std::vector<std::string> &labels) {
    const float room = ImGui::GetContentRegionAvail().x;
    label_column = 0;
    if (room < 52) return;
    const int limit = std::min(32, static_cast<int>(room * 0.45f));
    int widest = 0;
    for (const auto &label : labels) {
        const int width = cells(plain_label(label));
        if (width <= limit) widest = std::max(widest, width);
    }
    if (widest) label_column = widest + 2;
}

void end_form() { label_column = 0; }

bool fold(const char *label) {
    ImGui::PushStyleColor(ImGuiCol_Header, ImVec4(0, 0, 0, 0));
    ImGui::PushStyleColor(ImGuiCol_Text, static_cast<ImVec4>(fore_blue));
    const bool open = ImGui::CollapsingHeader(label);
    ImGui::PopStyleColor(2);
    return open;
}

// A step behind is a tick on a solid rail, the step on screen is its number,
// and those ahead are faint on a dotted rail. A light runs once along the
// rail into a step that was just reached; the glyphs stay as they are.
void step_heading(int step, int total, const std::string &title, ImU32 ink, const char *gloss) {
    static int shown = 0;
    static double since = -1;
    const double now = ImGui::GetTime(), light_seconds = 0.6;
    if (step != shown) {
        since = step == shown + 1 ? now : -1;
        shown = step;
    }
    const ImVec2 at = ImGui::GetCursorScreenPos();
    const int width = std::max(0, static_cast<int>(ImGui::GetContentRegionAvail().x) - 2);
    auto *draw = ImGui::GetWindowDrawList();
    const std::string lead = "Step " + std::to_string(step) + " of " + std::to_string(total) + " · ";
    const int rail = 3 * total - 2;
    const bool with_rail = cells(lead) + cells(title) + 2 + rail <= width;
    Pen pen{draw, at};
    pen.put(lead, fore_muted);
    pen.put(fit(title, std::max(1, width - cells(lead))), ink);
    if (!with_rail) {
        ImGui::Dummy(ImVec2(static_cast<float>(width), 1));
        return;
    }
    const float left = at.x + width - rail;
    pen.at.x = left;
    for (int i = 1; i <= total; ++i) {
        if (i > 1) pen.put(i <= step ? "━━" : "┄┄", i <= step ? ImU32(fore_green) : ImU32(fore_muted));
        if (i < step) pen.put("✓", fore_green);
        else pen.put(call_number(i - 1), i == step ? ImU32(fore_yellow) : ImU32(fore_muted));
    }
    const double age = now - since;
    if (motion() && step > 1 && since >= 0 && age < light_seconds) {
        // Three cells: the rail into this step, then its number.
        const int k = std::min(2, static_cast<int>(age / light_seconds * 3));
        draw->AddText(ImVec2(left + 3 * (step - 1) - 2 + k, at.y), fore_bright, k < 2 ? "━" : call_number(step - 1).c_str());
    }
    ImGui::Dummy(ImVec2(static_cast<float>(width - rail), 1));
    ImGui::SameLine(0, 0);
    ImGui::Dummy(ImVec2(static_cast<float>(rail), 1));
    if (gloss && ImGui::IsItemHovered()) hint(gloss);
}

float form_column() { return label_column; }

void form_label(const char *label) {
    const std::string text = plain_label(label);
    const float left = ImGui::GetCursorPosX();
    const bool beside = label_column > 0 && cells(text) + 2 <= label_column;
    // The whole label is a way to its control. It is a button of its own, so
    // that the press does not begin to drag the window: a drag that ends takes
    // the keyboard away again. It answers the press itself, not the release,
    // and the keyboard steps over it.
    const ImVec2 at = ImGui::GetCursorScreenPos();
    ImGui::PushItemFlag(ImGuiItemFlags_NoNav | ImGuiItemFlags_NoTabStop, true);
    ImGui::PushID(label);
    label_clicked = ImGui::InvisibleButton("##label", ImVec2(cells(text) + 1, 1),
                                           ImGuiButtonFlags_PressedOnClick | ImGuiButtonFlags_NoHoldingActiveId);
    ImGui::PopID();
    ImGui::PopItemFlag();
    ImGui::GetWindowDrawList()->AddText(at, fore_blue, text.c_str());
    if (beside) ImGui::SameLine(left + label_column);
    else if (label_column > 0) ImGui::SetCursorPosX(left + label_column);
    const float room = ImGui::GetContentRegionAvail().x - 3;
    ImGui::SetNextItemWidth(std::max(8.f, std::min(room, 64.f)));
}

std::vector<std::string> wrap_lines(const std::string &text, int width) {
    std::vector<std::string> lines;
    const char *start = text.c_str(), *end = start + text.size();
    while (start < end) {
        const char *next = ImGui::GetFont()->CalcWordWrapPositionA(1.0f, start, end, static_cast<float>(std::max(1, width)));
        if (next == start) next = end;
        lines.emplace_back(start, next);
        start = next;
        while (start < end && *start == ' ') ++start;
    }
    return lines;
}

ImVec2 text_box(const char *title, int rows, int outer) {
    const ImVec2 at = ImGui::GetCursorScreenPos();
    auto *draw = ImGui::GetWindowDrawList();
    std::string top = std::string("┌─ ") + title + " ", bottom = "└";
    for (int x = cells(top); x < outer - 1; ++x) top += "─";
    for (int x = 1; x < outer - 1; ++x) bottom += "─";
    draw->AddText(at, fore_blue, (top + "┐").c_str());
    for (int y = 1; y <= rows; ++y) {
        draw->AddText(ImVec2(at.x, at.y + y), fore_blue, "│");
        draw->AddText(ImVec2(at.x + outer - 1, at.y + y), fore_blue, "│");
    }
    draw->AddText(ImVec2(at.x, at.y + rows + 1), fore_blue, (bottom + "┘").c_str());
    ImGui::Dummy(ImVec2(static_cast<float>(outer), static_cast<float>(rows + 2)));
    return ImVec2(at.x + 2, at.y + 1);
}

} // namespace sb
